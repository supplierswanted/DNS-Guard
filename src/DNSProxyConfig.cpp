#include "dnsguard/DNSProxy.hpp"
#include <algorithm>
#include <array>
#include <charconv>
#include <fstream>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string_view>
#include <unordered_set>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

namespace dnsguard {
namespace {
std::istringstream openBounded(const std::filesystem::path& path, std::size_t limit) {
    std::ifstream file(path,std::ios::binary);
    if (!file) throw std::runtime_error("cannot open configuration file");
    std::string text(limit+1,'\0');
    file.read(text.data(),static_cast<std::streamsize>(text.size()));
    const auto count = static_cast<std::size_t>(file.gcount());
    if (count > limit) throw std::runtime_error("configuration file too large");
    if (!file.eof()) throw std::runtime_error("configuration file read failed");
    text.resize(count);
    return std::istringstream(std::move(text));
}
std::string trim(std::string s) {
    const auto first = s.find_first_not_of(" \t\r");
    return first == s.npos ? "" : s.substr(first, s.find_last_not_of(" \t\r") - first + 1);
}
unsigned number(const std::string& s, unsigned low, unsigned high) {
    unsigned n = 0;
    const auto r = std::from_chars(s.data(), s.data()+s.size(), n);
    if (r.ec != std::errc{} || r.ptr != s.data()+s.size() || n < low || n > high)
        throw std::runtime_error("configuration number outside allowed range");
    return n;
}
bool validIPv4Literal(const std::string& value) {
    std::size_t start = 0;
    for (int part = 0; part < 4; ++part) {
        const auto end = value.find('.', start);
        if (part == 3 ? end != std::string::npos : end == std::string::npos)
            return false;
        const auto stop = end == std::string::npos ? value.size() : end;
        if (stop == start || stop - start > 3) return false;
        unsigned octet = 0;
        const auto r = std::from_chars(value.data() + start, value.data() + stop, octet);
        if (r.ec != std::errc{} || r.ptr != value.data() + stop || octet > 255) return false;
        start = stop + 1;
    }
    return start == value.size() + 1;
}
bool validClientCidr(const std::string& value) {
    const auto slash = value.find('/');
    if (slash == std::string::npos || slash == 0 || slash + 1 == value.size()) return false;
    if (!validIPv4Literal(value.substr(0,slash))) return false;
    unsigned prefix = 0;
    const auto r = std::from_chars(value.data() + slash + 1, value.data() + value.size(), prefix);
    return r.ec == std::errc{} && r.ptr == value.data() + value.size() && prefix <= 32;
}
bool validClientCidrs(const std::string& value) {
    if (value.empty()) return false;
    std::size_t start = 0;
    for (;;) {
        const auto end = value.find(',',start);
        const auto token = trim(value.substr(start,end == std::string::npos ? end : end-start));
        if (!validClientCidr(token)) return false;
        if (end == std::string::npos) return true;
        start = end + 1;
    }
}
bool validIPv6Literal(const std::string& value) {
    in6_addr address{};
    return inet_pton(AF_INET6,value.c_str(),&address) == 1;
}
bool validClientCidr6(const std::string& value) {
    const auto slash = value.find('/');
    if (slash == std::string::npos || slash == 0 || slash + 1 == value.size()) return false;
    if (!validIPv6Literal(value.substr(0,slash))) return false;
    unsigned prefix = 0;
    const auto r = std::from_chars(value.data()+slash+1,value.data()+value.size(),prefix);
    return r.ec == std::errc{} && r.ptr == value.data()+value.size() && prefix <= 128;
}
bool validClientCidrs6(const std::string& value) {
    if (value.empty()) return false;
    std::size_t start = 0;
    for (;;) {
        const auto end = value.find(',',start);
        const auto token = trim(value.substr(start,end == std::string::npos ? end : end-start));
        if (!validClientCidr6(token)) return false;
        if (end == std::string::npos) return true;
        start = end + 1;
    }
}
void names(const std::filesystem::path& path, std::vector<Name>& out,
           std::vector<Name>& wildcards) {
    std::ifstream file(path,std::ios::binary);
    if (!file) throw std::runtime_error("cannot open domain list");
    file.seekg(0,std::ios::end);
    const auto length = file.tellg();
    if (length < 0 || length > static_cast<std::streamoff>(max_domain_list_bytes))
        throw std::runtime_error("domain list file too large");
    file.seekg(0);
    std::unordered_set<std::string> seen, wildcard_seen;
    for (const auto& existing : out)
        seen.insert(std::string(existing.wire.begin(),existing.wire.end()));
    for (const auto& existing : wildcards)
        wildcard_seen.insert(std::string(existing.wire.begin(),existing.wire.end()));
    std::size_t bytes = 0;
    for (std::string line; std::getline(file,line);) {
        if (line.size() > max_domain_list_bytes - bytes)
            throw std::runtime_error("domain list file too large");
        bytes += line.size();
        if (!file.eof()) {
            if (bytes == max_domain_list_bytes)
                throw std::runtime_error("domain list file too large");
            ++bytes;
        }
        line = trim(line.substr(0,line.find('#')));
        if (line.empty()) continue;
        const bool wildcard = line.starts_with("*.");
        if (wildcard) line.erase(0,2);
        Name name;
        if (line.empty()) throw std::runtime_error("invalid wildcard domain");
        if (line.back() == '.') line.pop_back();
        if (line.empty()) throw std::runtime_error("invalid wildcard domain");
        for (std::size_t pos = 0; pos < line.size();) {
            const auto end = line.find('.',pos);
            const auto label = line.substr(pos,end == line.npos ? end : end-pos);
            if (label.empty() || label.size() > 63) throw std::runtime_error("invalid domain label");
            name.wire.push_back(static_cast<std::uint8_t>(label.size()));
            for (char raw : label) {
                const auto c = static_cast<unsigned char>(raw);
                if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') || c == '-' || c == '_'))
                    throw std::runtime_error("domain lists require ASCII labels (use punycode for IDNs)");
                name.wire.push_back(static_cast<std::uint8_t>(
                    c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c));
            }
            if (end == line.npos) break;
            pos = end+1;
            if (pos == line.size()) throw std::runtime_error("empty domain label");
        }
        name.wire.push_back(0);
        if (!sameName(name,name))
            throw std::runtime_error("domain list size or name limit");
        auto& target = wildcard ? wildcards : out;
        auto& unique = wildcard ? wildcard_seen : seen;
        if (unique.insert(std::string(name.wire.begin(),name.wire.end())).second) {
            if (target.size() >= max_domain_list_entries)
                throw std::runtime_error("domain list size or name limit");
            target.push_back(std::move(name));
        }
    }
    if (!file.eof()) throw std::runtime_error("domain list read failed");
}
std::filesystem::path listPath(const std::filesystem::path& config_path,
                                const std::string& value) {
    if (value.find('\0') != std::string::npos)
        throw std::runtime_error("unsafe domain list path");
    const auto config_dir = std::filesystem::weakly_canonical(config_path.parent_path());
    const auto raw = std::filesystem::path(value);
    auto candidate = raw.is_absolute()
        ? std::filesystem::weakly_canonical(raw)
        : std::filesystem::weakly_canonical(config_dir / raw);
    std::error_code error;
    if (candidate.empty() || !std::filesystem::is_regular_file(candidate, error) || error)
        throw std::runtime_error("domain list must be a regular file");
    if (!raw.is_absolute()) {
        const auto relative = candidate.lexically_relative(config_dir);
        if (relative.empty() || *relative.begin() == ".." ||
            std::find(relative.begin(), relative.end(), "..") != relative.end())
            throw std::runtime_error("domain list must not escape the configuration directory");
    }
    return candidate;
}
void checkTotal(const ProxyConfig& config) {
    std::size_t remaining = max_domain_list_entries;
    const auto consume = [&](std::size_t count) {
        if (count > remaining) throw std::runtime_error("too many domain list entries");
        remaining -= count;
    };
    for (const auto count : {config.lists.allowed.size(),config.lists.denied.size(),
                             config.lists.allowed_wildcards.size(),config.lists.denied_wildcards.size()})
        consume(count);
    for (const auto& category : config.categories) {
        consume(category.exact.size());
        consume(category.wildcards.size());
    }
}
}
ProxyConfig loadProxyConfig(const std::filesystem::path& path) {
    auto file = openBounded(path, 65536);
    ProxyConfig config;
    config.config_path = std::filesystem::absolute(path);
    config.lists.enabled = true;
    config.lists.include_subdomains = true;
    std::set<std::string> keys;
    for (std::string line; std::getline(file,line);) {
        line = trim(line.substr(0,line.find('#')));
        if (line.empty()) continue;
        const auto equal = line.find('=');
        if (equal == line.npos) throw std::runtime_error("expected key=value");
        const auto key = trim(line.substr(0,equal)), value = trim(line.substr(equal+1));
        if (!keys.insert(key).second || value.empty()) throw std::runtime_error("duplicate or empty configuration");
        if (key == "listen_ipv4") config.listen_ipv4 = value;
        else if (key == "listen_ipv6") config.listen_ipv6 = value;
        else if (key == "allow_lan") config.allow_lan = number(value,0,1) != 0;
        else if (key == "allowed_clients") config.allowed_clients = value;
        else if (key == "allowed_clients_ipv6") config.allowed_clients_ipv6 = value;
        else if (key == "upstream_ipv4") config.upstream_ipv4 = value;
        else if (key == "listen_port") config.listen_port = static_cast<std::uint16_t>(number(value,1,65535));
        else if (key == "listen_ipv6_port") config.listen_ipv6_port = static_cast<std::uint16_t>(number(value,1,65535));
        else if (key == "upstream_port") config.upstream_port = static_cast<std::uint16_t>(number(value,1,65535));
        else if (key == "secondary_upstream_ipv4") config.secondary_upstream_ipv4 = value;
        else if (key == "secondary_upstream_port") config.secondary_upstream_port = static_cast<std::uint16_t>(number(value,1,65535));
        else if (key == "upstream_transport") {
            if (value == "udp") config.upstream_transport = DNSUpstreamTransport::udp;
            else if (value == "tcp") config.upstream_transport = DNSUpstreamTransport::tcp;
            else if (value == "doh") config.upstream_transport = DNSUpstreamTransport::doh;
            else if (value == "dot") throw std::runtime_error("RFC 7858 DoT is not implemented; refusing fake or unverifiable integration");
            else throw std::runtime_error("invalid upstream_transport");
        }
        else if (key == "doh_url") {
            if (value.rfind("https://",0) != 0) throw std::runtime_error("doh_url requires HTTPS");
            config.doh_url = value;
        }
        else if (key == "rebind_protection") config.rebind_protection = number(value,0,1) != 0;
        else if (key == "block_response") {
            if (value == "refused") config.block_response = BlockResponse::refused;
            else if (value == "nxdomain") config.block_response = BlockResponse::nxdomain;
            else if (value == "null_ip") config.block_response = BlockResponse::null_ip;
            else throw std::runtime_error("invalid block_response");
        }
        else if (key == "timeout_ms") config.timeout_ms = number(value,100,10000);
        else if (key == "workers") config.workers = number(value,1,32);
        else if (key == "queue_capacity") config.queue_capacity = number(value,1,256);
        else if (key == "blocklist") {
            config.blocklist_path = listPath(path,value);
            names(config.blocklist_path,config.lists.denied,config.lists.denied_wildcards);
            checkTotal(config);
        } else if (key == "feedlist") {
            config.feedlist_path = listPath(path,value);
            names(config.feedlist_path,config.lists.denied,config.lists.denied_wildcards);
            checkTotal(config);
        } else if (key == "allowlist") {
            config.allowlist_path = listPath(path,value);
            names(config.allowlist_path,config.lists.allowed,config.lists.allowed_wildcards);
            checkTotal(config);
        } else if (key.starts_with("category_")) {
            static constexpr std::array<std::string_view,dns_category_count> names_by_category{
                "malware", "phishing", "ads_trackers", "adult", "social_media",
                "gambling", "newly_registered", "cryptomining"};
            const auto name = std::string_view(key).substr(9);
            const auto found = std::find(names_by_category.begin(),names_by_category.end(),name);
            if (found == names_by_category.end()) throw std::runtime_error("unknown DNS category");
            const auto index = static_cast<std::size_t>(found - names_by_category.begin());
            config.category_paths[index] = listPath(path,value);
            names(config.category_paths[index],config.categories[index].exact,
                  config.categories[index].wildcards);
            checkTotal(config);
        }
        else throw std::runtime_error("unknown configuration key");
    }
    if (!file.eof()) throw std::runtime_error("configuration read failed");
    const bool loopback_listener = config.listen_ipv4.rfind("127.",0) == 0;
    if (!loopback_listener && (!config.allow_lan || !validClientCidrs(config.allowed_clients)))
        throw std::runtime_error("non-loopback listeners require allow_lan=1 and allowed_clients CIDR");
    if (!config.allowed_clients.empty() && !validClientCidrs(config.allowed_clients))
        throw std::runtime_error("allowed_clients must be an IPv4 CIDR");
    if (!validIPv6Literal(config.listen_ipv6))
        throw std::runtime_error("listen_ipv6 must be a valid IPv6 address");
    const bool loopback_listener6 = config.listen_ipv6 == "::1";
    if (config.listen_ipv6_port && !loopback_listener6 &&
        (!config.allow_lan || !validClientCidrs6(config.allowed_clients_ipv6)))
        throw std::runtime_error("non-loopback IPv6 listeners require an IPv6 client CIDR");
    if (config.allow_lan && !config.allowed_clients_ipv6.empty() &&
        !validClientCidrs6(config.allowed_clients_ipv6))
        throw std::runtime_error("allowed_clients_ipv6 must be an IPv6 CIDR");
    if (config.upstream_transport != DNSUpstreamTransport::doh &&
        (config.upstream_ipv4.empty() || !validIPv4Literal(config.upstream_ipv4)))
        throw std::runtime_error("upstream_ipv4 must be a valid IPv4 literal");
    if (config.upstream_transport != DNSUpstreamTransport::doh &&
        config.listen_ipv4 == config.upstream_ipv4 && config.listen_port == config.upstream_port)
        throw std::runtime_error("upstream endpoint must not equal the listener");
    if (config.upstream_transport == DNSUpstreamTransport::doh && config.doh_url.empty())
        throw std::runtime_error("doh_url is required for upstream_transport=doh");
    if (config.upstream_transport != DNSUpstreamTransport::doh && !config.doh_url.empty())
        throw std::runtime_error("doh_url is only valid for upstream_transport=doh");
    if (validateDNSDomainListsConfig(config.lists)) throw std::runtime_error("invalid domain list configuration");
    return config;
}
}
