#include "dnsguard/DNSProxy.hpp"
#include "dnsguard/DNSParser.hpp"
#include "ParserInternal.hpp"
#include "DNSResponseCache.hpp"
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <bcrypt.h>
#include <winhttp.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <unistd.h>
#endif
#include <algorithm>
#include <cerrno>
#include <array>
#include <atomic>
#include <chrono>
#include <charconv>
#include <condition_variable>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <thread>
#include <unordered_set>
#include <utility>
#include <system_error>

namespace dnsguard {
namespace {
using Clock = std::chrono::steady_clock;
#ifdef _WIN32
using Handle = SOCKET;
using Length = int;
using BufferLength = int;
constexpr Handle invalid = INVALID_SOCKET;
using Poll = WSAPOLLFD;
int pollSockets(Poll* p, unsigned count, int ms) { return WSAPoll(p,count,ms); }
void release(Handle h) { closesocket(h); }
struct Runtime {
    Runtime() { WSADATA data{}; if (WSAStartup(MAKEWORD(2,2),&data)) throw std::runtime_error("WSAStartup failed"); }
    ~Runtime() { WSACleanup(); }
};
#else
using Handle = int;
using Length = socklen_t;
using BufferLength = std::size_t;
constexpr Handle invalid = -1;
using Poll = pollfd;
int pollSockets(Poll* p, unsigned count, int ms) {
    const auto result = poll(p,count,ms);
    return result < 0 && errno == EINTR ? 0 : result;
}
void release(Handle h) { ::close(h); }
struct Runtime {};
#endif
struct Socket {
    Handle h = invalid;
    Socket() = default;
    explicit Socket(Handle value) : h(value) {}
    ~Socket() { if (h != invalid) release(h); }
    Socket(Socket&& other) noexcept : h(std::exchange(other.h,invalid)) {}
    Socket& operator=(Socket&& other) noexcept {
        if (this != &other) {
            if (h != invalid) release(h);
            h = std::exchange(other.h,invalid);
        }
        return *this;
    }
    Socket(const Socket&) = delete;
};
void nonblocking(Handle h) {
#ifdef _WIN32
    u_long yes = 1;
    if (ioctlsocket(h,static_cast<long>(FIONBIO),&yes)) throw std::runtime_error("nonblocking socket failed");
#else
    if (fcntl(h,F_SETFL,O_NONBLOCK) == -1) throw std::runtime_error("nonblocking socket failed");
#endif
}
Socket makeSocket(int type, int family = AF_INET) {
    Socket s(::socket(family,type,0));
    if (s.h == invalid) {
#ifdef _WIN32
        throw std::system_error(WSAGetLastError(),std::system_category(),"socket creation failed");
#else
        throw std::system_error(errno,std::system_category(),"socket creation failed");
#endif
    }
    nonblocking(s.h);
    return s;
}
sockaddr_in address(const std::string& ip, std::uint16_t port) {
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    if (inet_pton(AF_INET,ip.c_str(),&a.sin_addr) != 1) throw std::runtime_error("numeric IPv4 address required");
    return a;
}
std::pair<std::uint32_t,std::uint32_t> cidr(const std::string& value) {
    const auto slash = value.find('/');
    if (slash == std::string::npos) throw std::runtime_error("invalid client CIDR");
    const auto base = address(value.substr(0,slash),0);
    unsigned prefix = 0;
    const auto r = std::from_chars(value.data()+slash+1,value.data()+value.size(),prefix);
    if (r.ec != std::errc{} || r.ptr != value.data()+value.size() || prefix > 32)
        throw std::runtime_error("invalid client CIDR");
    const auto mask = prefix == 0 ? 0u : 0xffffffffu << (32-prefix);
    return {ntohl(base.sin_addr.s_addr) & mask,mask};
}
std::vector<std::pair<std::uint32_t,std::uint32_t>> cidrs(const std::string& value) {
    std::vector<std::pair<std::uint32_t,std::uint32_t>> result;
    std::size_t start = 0;
    for (;;) {
        const auto end = value.find(',',start);
        const auto token = value.substr(start,end == std::string::npos ? end : end-start);
        result.push_back(cidr(token));
        if (end == std::string::npos) return result;
        start = end + 1;
    }
}
std::pair<std::array<std::uint8_t,16>,std::array<std::uint8_t,16>> cidr6(const std::string& value) {
    const auto slash = value.find('/');
    if (slash == std::string::npos) throw std::runtime_error("invalid IPv6 client CIDR");
    in6_addr base{};
    if (inet_pton(AF_INET6,value.substr(0,slash).c_str(),&base) != 1)
        throw std::runtime_error("invalid IPv6 client CIDR");
    unsigned prefix = 0;
    const auto r = std::from_chars(value.data()+slash+1,value.data()+value.size(),prefix);
    if (r.ec != std::errc{} || r.ptr != value.data()+value.size() || prefix > 128)
        throw std::runtime_error("invalid IPv6 client CIDR");
    std::array<std::uint8_t,16> network{}, mask{};
    for (unsigned i=0; i<16; ++i) {
        const auto bits = std::min(8u, prefix > i*8 ? prefix-i*8 : 0u);
        mask[i] = bits == 0 ? 0 : static_cast<std::uint8_t>(0xffu << (8-bits));
        network[i] = base.s6_addr[i] & mask[i];
    }
    return {network,mask};
}
std::vector<std::pair<std::array<std::uint8_t,16>,std::array<std::uint8_t,16>>> cidr6s(const std::string& value) {
    std::vector<std::pair<std::array<std::uint8_t,16>,std::array<std::uint8_t,16>>> result;
    std::size_t start = 0;
    for (;;) {
        const auto end = value.find(',',start);
        result.push_back(cidr6(value.substr(start,end == std::string::npos ? end : end-start)));
        if (end == std::string::npos) return result;
        start = end + 1;
    }
}
bool ready(Handle h, short events, Clock::time_point end, std::stop_token stop) {
    while (!stop.stop_requested() && Clock::now() < end) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(end-Clock::now()).count();
        Poll p{h,events,0};
        const auto result = pollSockets(&p,1,static_cast<int>(std::clamp<decltype(left)>(left,1,50)));
        if (result > 0) return (p.revents & events) != 0;
        if (result < 0) return false;
    }
    return false;
}
bool connected(Handle h, const sockaddr_in& dest, Clock::time_point end, std::stop_token stop) {
    if (::connect(h,reinterpret_cast<const sockaddr*>(&dest),sizeof(dest)) == 0) return true;
    if (!ready(h,POLLOUT,end,stop)) return false;
    int error = 0;
    Length size = sizeof(error);
    return getsockopt(h,SOL_SOCKET,SO_ERROR,reinterpret_cast<char*>(&error),&size) == 0 && !error;
}
bool transfer(Handle h, std::span<std::uint8_t> bytes, bool writing,
              Clock::time_point end, std::stop_token stop) {
    while (!bytes.empty()) {
        if (!ready(h,writing ? POLLOUT : POLLIN,end,stop)) return false;
#ifdef MSG_NOSIGNAL
        constexpr int flags = MSG_NOSIGNAL;
#else
        constexpr int flags = 0;
#endif
        const auto size = static_cast<BufferLength>(bytes.size());
        const auto n = writing ? ::send(h,reinterpret_cast<const char*>(bytes.data()),size,flags)
                               : ::recv(h,reinterpret_cast<char*>(bytes.data()),size,0);
        if (n <= 0) return false;
        bytes = bytes.subspan(static_cast<std::size_t>(n));
    }
    return true;
}
bool frame(Handle h, Bytes& data, bool writing, Clock::time_point end, std::stop_token stop) {
    std::array<std::uint8_t,2> prefix{
        static_cast<std::uint8_t>(data.size() >> 8),static_cast<std::uint8_t>(data.size())};
    if (!transfer(h,prefix,writing,end,stop)) return false;
    if (!writing) {
        const auto size = (static_cast<unsigned>(prefix[0]) << 8) | prefix[1];
        if (size < 12) return false;
        data.resize(size);
    }
    return transfer(h,data,writing,end,stop);
}
DNSMessage parse(const Bytes& p) {
    auto result = parseDNSMessageBounded(p,{}, {4096,4096});
    if (auto* message = std::get_if<DNSMessage>(&result)) return std::move(*message);
    throw std::runtime_error("invalid DNS message");
}
void setId(Bytes& p, std::uint16_t id) {
    p[0] = static_cast<std::uint8_t>(id >> 8); p[1] = static_cast<std::uint8_t>(id);
}
void restoreQuestionCase(const Bytes& query, Bytes& response) {
    const auto uncompressedQuestionEnd = [](const Bytes& packet) {
        std::size_t offset = 12;
        while (offset < packet.size()) {
            const auto length = static_cast<unsigned>(packet[offset]);
            if (!length) return offset+5;
            if ((length & 0xc0u) != 0 || length > packet.size()-offset-1)
                return std::size_t{0};
            offset += 1+length;
        }
        return std::size_t{0};
    };
    const auto query_end = uncompressedQuestionEnd(query);
    if (!query_end || query_end > query.size() || query_end > response.size()) return;
    const auto response_end = uncompressedQuestionEnd(response);
    if (response_end != query_end) return;
    std::copy(query.begin()+12,query.begin()+static_cast<std::ptrdiff_t>(query_end),
              response.begin()+12);
}
Bytes reply(const DNSMessage& query, unsigned code, bool truncated = false) {
    // Rebuild an uncompressed single question, avoiding pointers into omitted sections.
    const auto& q = query.questions[0];
    Bytes p(12+q.name.wire.size()+4,0);
    setId(p,query.header.id);
    p[2] = static_cast<std::uint8_t>(0x80 | (query.header.rd ? 1 : 0) | (truncated ? 2 : 0));
    p[3] = static_cast<std::uint8_t>(0x80 | (query.header.cd ? 0x10 : 0) | code);
    p[5] = 1;
    std::copy(q.name.wire.begin(),q.name.wire.end(),p.begin()+12);
    auto at = 12+q.name.wire.size();
    for (auto n : {q.type,q.qclass}) {
        p[at++] = static_cast<std::uint8_t>(n >> 8); p[at++] = static_cast<std::uint8_t>(n);
    }
    return p;
}
Bytes blockedReply(const DNSMessage& query, BlockResponse mode) {
    if (mode == BlockResponse::refused) return reply(query,5);
    if (mode == BlockResponse::nxdomain) return reply(query,3);
    const auto& q = query.questions[0];
    if (q.qclass != 1 || (q.type != 1 && q.type != 28)) return reply(query,5);
    auto p = reply(query,0);
    p[7] = 1;
    const auto size = static_cast<std::uint8_t>(q.type == 1 ? 4 : 16);
    p.insert(p.end(), {0xc0,0x0c,static_cast<std::uint8_t>(q.type >> 8),
                       static_cast<std::uint8_t>(q.type),0,1,0,0,0,0,0,size});
    p.insert(p.end(),size,0);
    return p;
}
std::uint16_t randomId() {
    std::uint16_t id = 0;
#ifdef _WIN32
    if (BCryptGenRandom(nullptr,reinterpret_cast<PUCHAR>(&id),sizeof(id),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
        throw std::runtime_error("secure random ID failed");
#else
    if (getrandom(&id,sizeof(id),0) != sizeof(id)) throw std::runtime_error("secure random ID failed");
#endif
    return id;
}
bool matches(const DNSMessage& query, const DNSMessage& response, std::uint16_t id) {
    return response.header.qr && response.header.id == id && response.header.opcode == 0 &&
        response.questions.size() == 1 && sameName(query.questions[0].name,response.questions[0].name) &&
        query.questions[0].type == response.questions[0].type &&
        query.questions[0].qclass == response.questions[0].qclass;
}
bool localAddress(const IPv4& ip) {
    const auto a=ip[0], b=ip[1];
    return a == 0 || a == 10 || a == 127 || a >= 224 ||
        (a == 100 && b >= 64 && b <= 127) || (a == 169 && b == 254) ||
        (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168) ||
        (a == 198 && (b == 18 || b == 19));
}
bool localAddress(const IPv6& ip) {
    if ((ip[0] & 0xfe) == 0xfc || (ip[0] == 0xfe && (ip[1] & 0xc0) == 0x80) ||
        (std::all_of(ip.begin(),ip.end()-1,[](auto part) { return part == 0; }) && ip[15] <= 1))
        return true;
    return std::all_of(ip.begin(),ip.begin()+10,[](auto part) { return part == 0; }) &&
        ip[10] == 0xff && ip[11] == 0xff &&
        localAddress(IPv4{ip[12],ip[13],ip[14],ip[15]});
}
}

struct DNSProxy::Impl {
    struct Rules {
        bool enabled, subdomains;
        std::uint64_t generation;
        std::unordered_set<std::string> allowed, denied, allowed_wildcards, denied_wildcards;
        struct CategorySet { std::unordered_set<std::string> exact, wildcards; };
        std::array<CategorySet,dns_category_count> categories;

        static std::string key(const Name& name) {
            std::string value(name.wire.begin(),name.wire.end());
            for (auto& c : value)
                if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
            return value;
        }
        static bool contains(const std::unordered_set<std::string>& set,
                             const std::string& name, bool subdomains, bool exact = true) {
            if (exact && set.contains(name)) return true;
            if (subdomains || !exact) {
                for (std::size_t offset = 0; offset < name.size() && name[offset] != 0;) {
                    offset += static_cast<std::size_t>(static_cast<unsigned char>(name[offset])) + 1;
                    if (set.contains(name.substr(offset))) return true;
                }
            }
            return false;
        }
        explicit Rules(DNSDomainListsConfig value,
                       std::array<DNSCategoryList,dns_category_count> category_values,
                       std::uint64_t version)
            : enabled(value.enabled), subdomains(value.include_subdomains), generation(version) {
            allowed.reserve(value.allowed.size());
            denied.reserve(value.denied.size());
            allowed_wildcards.reserve(value.allowed_wildcards.size());
            denied_wildcards.reserve(value.denied_wildcards.size());
            for (const auto& name : value.allowed) allowed.insert(key(name));
            for (const auto& name : value.denied) denied.insert(key(name));
            for (const auto& name : value.allowed_wildcards) allowed_wildcards.insert(key(name));
            for (const auto& name : value.denied_wildcards) denied_wildcards.insert(key(name));
            for (std::size_t i=0; i<categories.size(); ++i) {
                categories[i].exact.reserve(category_values[i].exact.size());
                categories[i].wildcards.reserve(category_values[i].wildcards.size());
                for (const auto& name : category_values[i].exact)
                    categories[i].exact.insert(key(name));
                for (const auto& name : category_values[i].wildcards)
                    categories[i].wildcards.insert(key(name));
            }
        }
        bool rejects(const Name& name) const {
            if (!enabled) return false;
            const auto value = key(name);
            if (contains(allowed,value,subdomains) || contains(allowed_wildcards,value,true,false))
                return false;
            if (contains(denied,value,subdomains) || contains(denied_wildcards,value,true,false))
                return true;
            for (const auto& category : categories)
                if (contains(category.exact,value,subdomains) ||
                    contains(category.wildcards,value,true,false)) return true;
            return false;
        }
        bool allows(const Name& name) const {
            if (!enabled) return false;
            const auto value = key(name);
            return contains(allowed,value,subdomains) ||
                contains(allowed_wildcards,value,true,false);
        }
    };
    Runtime runtime;
    ProxyConfig config;
    std::atomic<std::shared_ptr<const Rules>> active_rules;
    DNSResponseCache cache;
    std::uint64_t next_generation = 1;
    sockaddr_in upstream{}, secondary{};
    bool has_secondary = false;
    std::vector<std::pair<std::uint32_t,std::uint32_t>> allowed_cidrs;
    std::vector<std::pair<std::array<std::uint8_t,16>,std::array<std::uint8_t,16>>> allowed_cidrs6;
    Socket udp, tcp, udp6, tcp6;
#ifdef _WIN32
    HINTERNET doh_session = nullptr;
    std::wstring doh_host;
    std::wstring doh_path;
    INTERNET_PORT doh_port = INTERNET_DEFAULT_HTTPS_PORT;
#endif
    struct Job {
        Bytes payload;
        sockaddr_storage client{};
        Length client_length{};
        Handle listener = invalid;
        Socket connection;
        Clock::time_point deadline;
    };
    struct WorkerConnections {
        Socket primary_tcp;
        Socket secondary_tcp;
#ifdef _WIN32
        HINTERNET doh_connect = nullptr;
        ~WorkerConnections() { if (doh_connect) WinHttpCloseHandle(doh_connect); }
#endif
    };
    struct Inflight {
        std::mutex mutex;
        std::condition_variable changed;
        bool done = false;
        Bytes answer;
    };
    std::mutex mutex;
    std::condition_variable changed;
    std::deque<Job> jobs;
    std::mutex inflight_mutex;
    std::unordered_map<std::string,std::shared_ptr<Inflight>> inflight;
    std::atomic<std::uint64_t> next_upstream{0};
    bool closing = false;
    std::atomic_flag started = ATOMIC_FLAG_INIT;
    std::vector<std::jthread> workers;

    ~Impl() {
#ifdef _WIN32
        if (doh_session) WinHttpCloseHandle(doh_session);
#endif
    }

    explicit Impl(ProxyConfig value) : config(std::move(value)) {
        if (config.upstream_transport == DNSUpstreamTransport::doh) {
#ifdef _WIN32
            if (config.doh_url.empty()) throw std::runtime_error("doh_url is required");
            int needed = MultiByteToWideChar(CP_UTF8,0,config.doh_url.c_str(),-1,nullptr,0);
            if (needed <= 0) throw std::runtime_error("invalid doh_url");
            std::wstring url(static_cast<std::size_t>(needed),L'\0');
            if (!MultiByteToWideChar(CP_UTF8,0,config.doh_url.c_str(),-1,url.data(),needed))
                throw std::runtime_error("invalid doh_url");
            if (!url.empty() && url.back() == L'\0') url.pop_back();
            URL_COMPONENTS components{};
            components.dwStructSize = sizeof(components);
            std::wstring host(1024,L'\0'), path(4096,L'\0');
            components.lpszHostName = host.data();
            components.dwHostNameLength = static_cast<DWORD>(host.size());
            components.lpszUrlPath = path.data();
            components.dwUrlPathLength = static_cast<DWORD>(path.size());
            if (!WinHttpCrackUrl(url.c_str(),0,0,&components) ||
                components.nScheme != INTERNET_SCHEME_HTTPS ||
                components.dwHostNameLength == 0)
                throw std::runtime_error("invalid HTTPS DoH URL");
            doh_host.assign(host.data(),components.dwHostNameLength);
            doh_path.assign(path.data(),components.dwUrlPathLength);
            if (doh_path.empty()) doh_path=L"/dns-query";
            doh_port = components.nPort ? components.nPort : INTERNET_DEFAULT_HTTPS_PORT;
            doh_session = WinHttpOpen(L"DNS-Guard/1.0",
                WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0);
            if (!doh_session) throw std::runtime_error("WinHTTP DoH session unavailable");
            if (!WinHttpSetTimeouts(doh_session,
                    static_cast<int>(config.timeout_ms),
                    static_cast<int>(config.timeout_ms),
                    static_cast<int>(config.timeout_ms),
                    static_cast<int>(config.timeout_ms)))
                throw std::runtime_error("could not configure WinHTTP DoH timeouts");
#else
            throw std::runtime_error("RFC 8484 DoH is only implemented through WinHTTP on Windows");
#endif
        }
        const auto local = address(config.listen_ipv4,config.listen_port);
        if (config.upstream_transport != DNSUpstreamTransport::doh)
            upstream = address(config.upstream_ipv4,config.upstream_port);
        if (config.upstream_transport != DNSUpstreamTransport::doh &&
            !config.secondary_upstream_ipv4.empty()) {
            secondary = address(config.secondary_upstream_ipv4,config.secondary_upstream_port);
            has_secondary = true;
        }
        const auto upstream_ip = ntohl(upstream.sin_addr.s_addr);
        const auto secondary_ip = ntohl(secondary.sin_addr.s_addr);
        const bool non_loopback4 = (ntohl(local.sin_addr.s_addr) >> 24) != 127;
        const bool non_loopback6 = config.listen_ipv6 != "::1";
        if ((non_loopback4 && (!config.allow_lan || config.allowed_clients.empty())) ||
            (config.listen_ipv6_port && non_loopback6 &&
             (!config.allow_lan || config.allowed_clients_ipv6.empty())) || !config.listen_port ||
            (config.upstream_transport != DNSUpstreamTransport::doh &&
             (!config.upstream_port || !upstream_ip || (upstream_ip >> 24) >= 224)) ||
            (upstream.sin_addr.s_addr == local.sin_addr.s_addr && upstream.sin_port == local.sin_port) ||
            (!has_secondary && config.secondary_upstream_port != 53) ||
            (has_secondary && (!config.secondary_upstream_port || !secondary_ip ||
             (secondary_ip >> 24) >= 224 ||
             (secondary.sin_addr.s_addr == local.sin_addr.s_addr && secondary.sin_port == local.sin_port) ||
             (secondary.sin_addr.s_addr == upstream.sin_addr.s_addr && secondary.sin_port == upstream.sin_port))) ||
            config.timeout_ms < 100 || config.timeout_ms > 10000 ||
            !config.workers || config.workers > 32 || !config.queue_capacity || config.queue_capacity > 256 ||
            validateDNSDomainListsConfig(config.lists))
            throw std::runtime_error("unsafe or invalid proxy configuration");
        if (config.allow_lan) {
            if (!config.allowed_clients.empty()) {
                allowed_cidrs = cidrs(config.allowed_clients);
            }
            if (!config.allowed_clients_ipv6.empty()) {
                allowed_cidrs6 = cidr6s(config.allowed_clients_ipv6);
            }
        }
        std::size_t remaining = max_domain_list_entries;
        for (const auto& category : config.categories)
            for (const auto* names : {&category.exact,&category.wildcards}) {
                if (names->size() > remaining || std::any_of(names->begin(),names->end(),
                    [](const Name& name) { return !sameName(name,name); }))
                    throw std::runtime_error("unsafe or invalid category configuration");
                remaining -= names->size();
            }
        for (const auto size : {config.lists.allowed.size(),config.lists.denied.size(),
                                config.lists.allowed_wildcards.size(),config.lists.denied_wildcards.size()}) {
            if (size > remaining) throw std::runtime_error("too many domain list entries");
            remaining -= size;
        }
        active_rules.store(std::make_shared<const Rules>(
            std::move(config.lists),std::move(config.categories),next_generation));
        udp = makeSocket(SOCK_DGRAM); tcp = makeSocket(SOCK_STREAM);
#ifdef _WIN32
        int exclusive = 1;
        for (auto h : {udp.h,tcp.h})
            if (setsockopt(h,SOL_SOCKET,SO_EXCLUSIVEADDRUSE,reinterpret_cast<char*>(&exclusive),sizeof(exclusive)))
                throw std::runtime_error("exclusive socket bind failed");
#endif
        for (auto h : {udp.h,tcp.h})
            if (::bind(h,reinterpret_cast<const sockaddr*>(&local),sizeof(local))) {
#ifdef _WIN32
                throw std::system_error(WSAGetLastError(),std::system_category(),"IPv4 listener bind failed");
#else
                throw std::system_error(errno,std::system_category(),"IPv4 listener bind failed");
#endif
            }
        if (::listen(tcp.h,static_cast<int>(config.queue_capacity))) throw std::runtime_error("listen failed");
        if (config.listen_ipv6_port) {
            sockaddr_in6 local6{};
            local6.sin6_family = AF_INET6;
            local6.sin6_port = htons(config.listen_ipv6_port);
            if (inet_pton(AF_INET6,config.listen_ipv6.c_str(),&local6.sin6_addr) != 1)
                throw std::runtime_error("invalid IPv6 listener address");
            udp6 = makeSocket(SOCK_DGRAM,AF_INET6);
            tcp6 = makeSocket(SOCK_STREAM,AF_INET6);
            int yes = 1;
            for (auto h : {udp6.h,tcp6.h}) {
                if (setsockopt(h,IPPROTO_IPV6,IPV6_V6ONLY,reinterpret_cast<char*>(&yes),sizeof(yes)))
                    throw std::runtime_error("IPv6-only socket failed");
#ifdef _WIN32
                if (setsockopt(h,SOL_SOCKET,SO_EXCLUSIVEADDRUSE,reinterpret_cast<char*>(&yes),sizeof(yes)))
                    throw std::runtime_error("exclusive IPv6 socket bind failed");
#endif
                if (::bind(h,reinterpret_cast<const sockaddr*>(&local6),sizeof(local6))) {
#ifdef _WIN32
                    throw std::system_error(WSAGetLastError(),std::system_category(),"IPv6 loopback bind failed");
#else
                    throw std::system_error(errno,std::system_category(),"IPv6 loopback bind failed");
#endif
                }
            }
            if (::listen(tcp6.h,static_cast<int>(config.queue_capacity)))
                throw std::runtime_error("IPv6 listen failed");
        }
    }
    Bytes exchangeDoh(Bytes query, const DNSMessage& message,
                      Clock::time_point end, std::stop_token stop,
                      const Rules& rules,
#ifdef _WIN32
                      HINTERNET& persistent_connect) {
#else
                      void*& persistent_connect) {
#endif
#ifdef _WIN32
        if (stop.stop_requested() || doh_session == nullptr) return {};
        if (persistent_connect == nullptr) {
            persistent_connect = WinHttpConnect(doh_session,doh_host.c_str(),
                                                doh_port,0);
            if (!persistent_connect) return {};
        }
        const auto id = randomId();
        setId(query,id);
        HINTERNET request = WinHttpOpenRequest(persistent_connect,L"POST",
            doh_path.c_str(),nullptr,WINHTTP_NO_REFERER,
            WINHTTP_DEFAULT_ACCEPT_TYPES,WINHTTP_FLAG_SECURE);
        if (!request) return {};
        Bytes answer;
        DWORD status = 0, status_size = sizeof(status);
        const bool sent = WinHttpAddRequestHeaders(request,
            L"Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n",
            static_cast<DWORD>(-1L),WINHTTP_ADDREQ_FLAG_ADD) &&
            WinHttpSendRequest(request,WINHTTP_NO_ADDITIONAL_HEADERS,0,
                query.data(),static_cast<DWORD>(query.size()),
                static_cast<DWORD>(query.size()),0);
        if (sent && WinHttpReceiveResponse(request,nullptr)) {
            WinHttpQueryHeaders(request,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,
                WINHTTP_HEADER_NAME_BY_INDEX,&status,&status_size,WINHTTP_NO_HEADER_INDEX);
            if (status == 200) {
                for (;;) {
                    DWORD available = 0;
                    if (!WinHttpQueryDataAvailable(request,&available)) break;
                    if (!available) break;
                    if (available > 65535 || answer.size()+available > 65535) break;
                    const auto offset=answer.size();
                    answer.resize(offset+available);
                    DWORD read=0;
                    if (!WinHttpReadData(request,answer.data()+offset,available,&read)) {
                        answer.clear(); break;
                    }
                    answer.resize(offset+read);
                    if (!read) break;
                }
            }
        }
        WinHttpCloseHandle(request);
        if (answer.size()<12 || Clock::now()>end) return {};
        const auto response=parse(answer);
        if (!matches(message,response,id)) return {};
        const Name* current = &message.questions[0].name;
        for (unsigned hop=0; hop<16; ++hop) {
            const auto record=std::find_if(response.answers.begin(),response.answers.end(),
                [&](const Record& rr) { return rr.type==5 &&
                    rr.rrclass==message.questions[0].qclass && sameName(rr.owner,*current); });
            if (record==response.answers.end()) break;
            if (std::find_if(std::next(record),response.answers.end(),
                    [&](const Record& rr) { return rr.type==5 &&
                        rr.rrclass==record->rrclass && sameName(rr.owner,record->owner); }) !=
                    response.answers.end())
                return reply(message,2);
            const auto* target=std::get_if<Name>(&record->data);
            if (!target) break;
            if (rules.rejects(*target)) return blockedReply(message,config.block_response);
            if (sameName(*current,*target)) break;
            current=target;
            if (hop==15) return reply(message,2);
        }
        if (config.rebind_protection && !rules.allows(message.questions[0].name)) {
            for (const auto& rr:response.answers) {
                if (rr.rrclass!=1 || !sameName(rr.owner,*current)) continue;
                if (const auto* ip=std::get_if<IPv4>(&rr.data); ip && localAddress(*ip))
                    return reply(message,5);
                if (const auto* ip=std::get_if<IPv6>(&rr.data); ip && localAddress(*ip))
                    return reply(message,5);
            }
        }
        setId(answer,message.header.id);
        return answer;
#else
        (void)query; (void)message; (void)end; (void)stop; (void)rules;
        (void)persistent_connect;
        return {};
#endif
    }
    Bytes exchange(Bytes query, const DNSMessage& message, bool use_tcp,
                   Clock::time_point end, std::stop_token stop,
                   const Rules& rules, const sockaddr_in& server, Socket& persistent_tcp) {
        const auto id = randomId();
        setId(query,id);
        Bytes answer;
        std::optional<DNSMessage> validated_response;
        if (use_tcp) {
            bool received = false;
            for (unsigned attempt = 0; attempt < 2 && !received; ++attempt) {
                if (persistent_tcp.h == invalid) {
                    try {
                        persistent_tcp = makeSocket(SOCK_STREAM);
                    } catch (const std::runtime_error&) {
                        return {};
                    }
                    if (!connected(persistent_tcp.h,server,end,stop)) {
                        persistent_tcp = Socket{};
                        continue;
                    }
                }
                if (frame(persistent_tcp.h,query,true,end,stop) &&
                    frame(persistent_tcp.h,answer,false,end,stop)) {
                    received = true;
                } else {
                    persistent_tcp = Socket{};
                }
            }
            if (!received) return {};
        } else {
            Socket remote = makeSocket(SOCK_DGRAM);
            if (!connected(remote.h,server,end,stop)) return {};
            if (!ready(remote.h,POLLOUT,end,stop) ||
                ::send(remote.h,reinterpret_cast<const char*>(query.data()),static_cast<BufferLength>(query.size()),0)
                    != static_cast<int>(query.size())) return {};
            std::array<std::uint8_t,65536> received;
            bool matched = false;
            while (ready(remote.h,POLLIN,end,stop)) {
                const auto count = ::recv(remote.h,reinterpret_cast<char*>(received.data()),
                                          static_cast<BufferLength>(received.size()),0);
                if (count < 12 || count > 65535) continue;
                answer.assign(received.begin(),received.begin()+count);
                // A TC response may omit part of a section. Parse its question separately
                // and only retry TCP after validating its source, ID, opcode and question.
                if ((answer[2] & 2) != 0) {
                    try {
                        detail::Cursor cursor{answer,0,answer.size()};
                        DNSMessage partial{};
                        partial.header = detail::readHeader(cursor);
                        if (partial.header.questions != 1) continue;
                        detail::Names names{{},64,4096};
                        partial.questions.push_back(detail::readQuestion(cursor,names));
                        if (matches(message,partial,id))
                            return exchange(std::move(query),message,true,end,stop,rules,server,persistent_tcp);
                    } catch (const std::exception&) {
                    }
                    continue;
                }
                try {
                    auto response = parse(answer);
                    if (matches(message,response,id)) {
                        validated_response.emplace(std::move(response));
                        matched = true;
                        break;
                    }
                } catch (const std::exception&) {
                }
            }
            if (!matched) return {};
        }
        if (!validated_response) {
            try {
                validated_response.emplace(parse(answer));
            } catch (const std::exception&) {
                if (use_tcp) persistent_tcp = Socket{};
                return {};
            }
        }
        const auto& response = *validated_response;
        if (!matches(message,response,id)) {
            if (use_tcp) persistent_tcp = Socket{};
            return {};
        }
        const Name* current = &message.questions[0].name;
        // Follow only the queried CNAME chain; cap work on cyclic or hostile answers.
        for (unsigned hop = 0; hop < 16; ++hop) {
            const auto record = std::find_if(response.answers.begin(),response.answers.end(),
                [&](const Record& rr) { return rr.type == 5 && rr.rrclass == message.questions[0].qclass &&
                    sameName(rr.owner,*current); });
            if (record == response.answers.end()) break;
            if (std::find_if(std::next(record),response.answers.end(),
                    [&](const Record& rr) { return rr.type == 5 && rr.rrclass == record->rrclass &&
                        sameName(rr.owner,record->owner); }) != response.answers.end())
                return reply(message,2);
            const auto* target = std::get_if<Name>(&record->data);
            if (!target) break;
            if (rules.rejects(*target)) return blockedReply(message,config.block_response);
            if (sameName(*current,*target)) break;
            current = target;
            if (hop == 15) return reply(message,2);
        }
        if (config.rebind_protection && !rules.allows(message.questions[0].name)) {
            for (const auto& rr : response.answers) {
                if (rr.rrclass != 1 || !sameName(rr.owner,*current)) continue;
                if (const auto* ip = std::get_if<IPv4>(&rr.data); ip && localAddress(*ip))
                    return reply(message,5);
                if (const auto* ip = std::get_if<IPv6>(&rr.data); ip && localAddress(*ip))
                    return reply(message,5);
            }
        }
        setId(answer,message.header.id);
        return answer;
    }
    Bytes process(const Bytes& packet, bool use_tcp, Clock::time_point end, std::stop_token stop,
                  WorkerConnections& connections) {
        const auto query = parse(packet);
        const auto rules = active_rules.load();
        if (query.header.qr || query.header.opcode != 0 || query.questions.size() != 1 ||
            !query.answers.empty() || !query.authority.empty()) return {};
        if (query.questions[0].type == 251 || query.questions[0].type == 252 ||
            std::any_of(query.additional.begin(),query.additional.end(),
                        [](const Record& rr) { return rr.type == 249 || rr.type == 250; }))
            return reply(query,5); // Transfers and authenticated ID rewriting are unsupported.
        if (rules->rejects(query.questions[0].name)) return blockedReply(query,config.block_response);
        const bool cacheable = !query.edns && query.additional.empty() &&
            query.questions[0].qclass == 1 &&
            (query.questions[0].type == 1 || query.questions[0].type == 28);
        if (cacheable)
            if (auto hit = cache.get(packet,rules->generation)) {
                restoreQuestionCase(packet,*hit);
                return std::move(*hit);
            }
        std::string coalesce_key;
        std::shared_ptr<Inflight> pending;
        bool coalesce_owner = false;
        if (cacheable) {
            coalesce_key.assign(packet.begin()+2,packet.end());
            std::size_t offset = 10;
            while (offset < coalesce_key.size()) {
                const auto length = static_cast<unsigned char>(coalesce_key[offset]);
                if (!length || (length & 0xc0u) == 0xc0u ||
                    length > coalesce_key.size()-offset-1) break;
                for (std::size_t i=offset+1;i<offset+1+length;++i) {
                    auto& c = coalesce_key[i];
                    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c+('a'-'A'));
                }
                offset += 1+length;
            }
            for (const unsigned shift : std::array<unsigned,8>{0,8,16,24,32,40,48,56})
                coalesce_key.push_back(static_cast<char>(rules->generation >> shift));
            coalesce_key.push_back(use_tcp ? '\1' : '\0');
            {
                std::lock_guard lock(inflight_mutex);
                const auto found = inflight.find(coalesce_key);
                if (found != inflight.end()) {
                    pending = found->second;
                } else {
                    pending = std::make_shared<Inflight>();
                    inflight.emplace(coalesce_key,pending);
                    coalesce_owner = true;
                }
            }
            if (!coalesce_owner) {
                std::unique_lock pending_lock(pending->mutex);
                if (!pending->changed.wait_until(pending_lock,end,
                        [&] { return pending->done || stop.stop_requested(); }) || !pending->done)
                    return reply(query,2);
                auto result = pending->answer;
                if (!result.empty()) {
                    setId(result,query.header.id);
                    restoreQuestionCase(packet,result);
                }
                return result;
            }
        }
        Bytes result;
        try {
            const auto now = Clock::now();
            const auto first_end = has_secondary ? now + (end-now)/2 : end;
            const bool prefer_secondary = has_secondary &&
                (next_upstream.fetch_add(1,std::memory_order_relaxed) & 1u);
            const auto& first_server = prefer_secondary ? secondary : upstream;
            const auto& second_server = prefer_secondary ? upstream : secondary;
            auto& first_connection = prefer_secondary
                ? connections.secondary_tcp : connections.primary_tcp;
            auto& second_connection = prefer_secondary
                ? connections.primary_tcp : connections.secondary_tcp;
            if (config.upstream_transport == DNSUpstreamTransport::doh) {
#ifdef _WIN32
                result = exchangeDoh(packet,query,first_end,stop,*rules,connections.doh_connect);
#else
                result = {};
#endif
            } else {
                result = exchange(packet,query,use_tcp,first_end,stop,*rules,first_server,
                                  first_connection);
            }
            if (result.empty() && has_secondary)
                result = exchange(packet,query,use_tcp,end,stop,*rules,second_server,
                                  second_connection);
            if (result.empty()) result = reply(query,2);
            const auto udp_limit = query.edns ? std::clamp<unsigned>(query.edns->udp_payload_size,512,4096) : 512u;
            if (!use_tcp && result.size() > udp_limit) result = reply(query,0,true);
            if (cacheable && (result[3] & 0x0f) != 2)
                cache.put(packet,result,query,rules->generation);
        } catch (const std::exception&) { result = reply(query,2); }
        if (coalesce_owner) {
            {
                std::lock_guard lock(pending->mutex);
                pending->answer = result;
                pending->done = true;
            }
            pending->changed.notify_all();
            std::lock_guard lock(inflight_mutex);
            const auto found = inflight.find(coalesce_key);
            if (found != inflight.end() && found->second == pending) inflight.erase(found);
        }
        return result;
    }
    void work(std::stop_token stop) {
        WorkerConnections connections;
        for (;;) {
            Job job;
            {
                std::unique_lock lock(mutex);
                changed.wait(lock,[&] { return closing || !jobs.empty(); });
                if (closing) return;
                job = std::move(jobs.front()); jobs.pop_front();
            }
            try {
                if (job.connection.h != invalid) {
                    for (unsigned n=0; n<64 && !stop.stop_requested(); ++n) {
                        const auto deadline = Clock::now()+std::chrono::milliseconds(config.timeout_ms);
                        Bytes request;
                        if (!frame(job.connection.h,request,false,deadline,stop)) break;
                        auto answer = process(request,true,deadline,stop,connections);
                        if (answer.empty() || !frame(job.connection.h,answer,true,deadline,stop)) break;
                    }
                } else {
                    auto answer = process(job.payload,false,job.deadline,stop,connections);
                    if (!answer.empty() && !stop.stop_requested())
                        ::sendto(job.listener,reinterpret_cast<const char*>(answer.data()),static_cast<BufferLength>(answer.size()),0,
                                 reinterpret_cast<const sockaddr*>(&job.client),job.client_length);
                }
            } catch (const std::exception&) {
                // Malformed input, resource exhaustion or a peer disconnect ends this job.
            }
        }
    }
    void finish() {
        {
            std::lock_guard lock(mutex);
            closing = true; jobs.clear();
        }
        for (auto& worker : workers) worker.request_stop();
        changed.notify_all();
        workers.clear();
    }
    struct FileStamp {
        std::filesystem::file_time_type modified;
        std::uintmax_t size;
        std::uint64_t hash;
        bool operator==(const FileStamp&) const = default;
    };
    static std::optional<FileStamp> fileStamp(const std::filesystem::path& path,
                                               const std::optional<FileStamp>& previous,
                                               bool full_scan) {
        if (path.empty()) return std::nullopt;
        std::error_code error;
        const auto size = std::filesystem::file_size(path,error);
        if (error || size > max_domain_list_bytes) return std::nullopt;
        const auto modified = std::filesystem::last_write_time(path,error);
        if (error) return std::nullopt;
        if (!full_scan && size > 4 * 1024 * 1024 && previous &&
            previous->size == size && previous->modified == modified)
            return previous;
        std::ifstream file(path,std::ios::binary);
        if (!file) return std::nullopt;
        std::array<char,8192> buffer;
        std::uint64_t hash = 14695981039346656037ull;
        std::size_t total = 0;
        // Windows can give two quick replacements the same modification time.
        while (file.read(buffer.data(),static_cast<std::streamsize>(buffer.size())) || file.gcount()) {
            const auto count = static_cast<std::size_t>(file.gcount());
            if (count > max_domain_list_bytes - total) return std::nullopt;
            total += count;
            for (std::size_t i = 0; i < count; ++i)
                hash = (hash ^ static_cast<unsigned char>(buffer[i])) * 1099511628211ull;
        }
        return file.eof() ? std::optional{FileStamp{modified,size,hash}} : std::nullopt;
    }
    void refreshLists(std::optional<FileStamp>& block_stamp,
                      std::optional<FileStamp>& allow_stamp,
                      std::optional<FileStamp>& feed_stamp,
                      std::array<std::optional<FileStamp>,dns_category_count>& category_stamps,
                      bool full_scan) {
        if (config.config_path.empty() || (config.blocklist_path.empty() &&
            config.allowlist_path.empty() && config.feedlist_path.empty() &&
            std::all_of(config.category_paths.begin(),config.category_paths.end(),
                [](const auto& path) { return path.empty(); }))) return;
        const auto block = fileStamp(config.blocklist_path,block_stamp,full_scan);
        const auto allow = fileStamp(config.allowlist_path,allow_stamp,full_scan);
        const auto feed = fileStamp(config.feedlist_path,feed_stamp,full_scan);
        auto category = category_stamps;
        for (std::size_t i=0; i<category.size(); ++i)
            category[i] = fileStamp(config.category_paths[i],category_stamps[i],full_scan);
        if (block == block_stamp && allow == allow_stamp && feed == feed_stamp &&
            category == category_stamps) return;
        try {
            auto fresh = loadProxyConfig(config.config_path);
            if (fresh.blocklist_path != config.blocklist_path || fresh.allowlist_path != config.allowlist_path ||
                fresh.feedlist_path != config.feedlist_path ||
                fresh.category_paths != config.category_paths ||
                fresh.listen_ipv4 != config.listen_ipv4 || fresh.listen_port != config.listen_port ||
                fresh.allow_lan != config.allow_lan || fresh.allowed_clients != config.allowed_clients ||
                fresh.listen_ipv6 != config.listen_ipv6 || fresh.allowed_clients_ipv6 != config.allowed_clients_ipv6 ||
                fresh.listen_ipv6_port != config.listen_ipv6_port || fresh.upstream_ipv4 != config.upstream_ipv4 ||
                fresh.upstream_port != config.upstream_port ||
                fresh.secondary_upstream_ipv4 != config.secondary_upstream_ipv4 ||
                fresh.secondary_upstream_port != config.secondary_upstream_port ||
                fresh.upstream_transport != config.upstream_transport ||
                fresh.doh_url != config.doh_url ||
                fresh.rebind_protection != config.rebind_protection ||
                fresh.block_response != config.block_response ||
                fresh.timeout_ms != config.timeout_ms ||
                fresh.workers != config.workers || fresh.queue_capacity != config.queue_capacity)
                throw std::runtime_error("restart required for non-list configuration changes");
            active_rules.store(std::make_shared<const Rules>(
                std::move(fresh.lists),std::move(fresh.categories),++next_generation));
            block_stamp = block;
            allow_stamp = allow;
            feed_stamp = feed;
            category_stamps = category;
        } catch (const std::exception& error) {
            std::cerr << "DNS list reload rejected: " << error.what() << '\n';
        }
    }
    void run(std::stop_token stop) {
        if (started.test_and_set()) throw std::logic_error("DNSProxy run may only be called once");
        try {
            // One bounded receive area; queued jobs own only their actual payload.
            std::array<std::uint8_t,65536> received;
            for (unsigned i=0;i<config.workers;++i)
                workers.emplace_back([this](std::stop_token token) { work(token); });
            std::optional<FileStamp> block_stamp, allow_stamp, feed_stamp;
            std::array<std::optional<FileStamp>,dns_category_count> category_stamps;
            auto next_reload = Clock::time_point::min();
            auto next_full_scan = Clock::time_point::min();
            while (!stop.stop_requested()) {
                if (Clock::now() >= next_reload) {
                    const auto now = Clock::now();
                    const bool full_scan = now >= next_full_scan;
                    refreshLists(block_stamp,allow_stamp,feed_stamp,category_stamps,full_scan);
                    if (full_scan) next_full_scan = Clock::now() + std::chrono::seconds(30);
                    next_reload = Clock::now() + std::chrono::seconds(1);
                }
                std::array<Poll,4> listeners{{{udp.h,POLLIN,0},{tcp.h,POLLIN,0},
                                              {udp6.h,POLLIN,0},{tcp6.h,POLLIN,0}}};
                const unsigned listener_count = config.listen_ipv6_port ? 4u : 2u;
                const auto count = pollSockets(listeners.data(),listener_count,50);
                if (count < 0) throw std::runtime_error("listener polling failed");
                for (unsigned i=0;i<listener_count;++i) {
                    if (!(listeners[i].revents & POLLIN)) continue;
                    Job job;
                    job.deadline = Clock::now()+std::chrono::milliseconds(config.timeout_ms);
                    job.client_length = sizeof(job.client);
                    if (i % 2 == 0) {
                        job.listener = listeners[i].fd;
                        const auto n = ::recvfrom(job.listener,reinterpret_cast<char*>(received.data()),
                            static_cast<BufferLength>(received.size()),0,reinterpret_cast<sockaddr*>(&job.client),&job.client_length);
                        if (n < 12 || n > 65535) continue;
                        job.payload.assign(received.begin(),received.begin()+n);
                    } else {
                        job.connection = Socket(::accept(listeners[i].fd,reinterpret_cast<sockaddr*>(&job.client),&job.client_length));
                        if (job.connection.h == invalid) continue;
                        nonblocking(job.connection.h);
                    }
                    const bool loopback = job.client.ss_family == AF_INET
                        ? (ntohl(reinterpret_cast<const sockaddr_in*>(&job.client)->sin_addr.s_addr) >> 24) == 127
                        : job.client.ss_family == AF_INET6 &&
                          IN6_IS_ADDR_LOOPBACK(&reinterpret_cast<const sockaddr_in6*>(&job.client)->sin6_addr);
                    const auto client4 = job.client.ss_family == AF_INET
                        ? ntohl(reinterpret_cast<const sockaddr_in*>(&job.client)->sin_addr.s_addr) : 0u;
                    const bool allowed_lan = config.allow_lan && job.client.ss_family == AF_INET &&
                        std::any_of(allowed_cidrs.begin(),allowed_cidrs.end(),[client4](const auto& range) {
                            return (client4 & range.second) == range.first;
                        });
                    bool allowed_lan6 = false;
                    if (config.allow_lan && job.client.ss_family == AF_INET6 && !allowed_cidrs6.empty()) {
                        const auto* address6 = &reinterpret_cast<const sockaddr_in6*>(&job.client)->sin6_addr;
                        allowed_lan6 = std::any_of(allowed_cidrs6.begin(),allowed_cidrs6.end(),[address6](const auto& range) {
                            for (std::size_t n=0; n<16; ++n)
                                if ((address6->s6_addr[n] & range.second[n]) != range.first[n]) return false;
                            return true;
                        });
                    }
                    if (!loopback && !allowed_lan && !allowed_lan6) continue;
                    {
                        std::lock_guard lock(mutex);
                        if (jobs.size() >= config.queue_capacity) continue;
                        jobs.push_back(std::move(job));
                    }
                    changed.notify_one();
                }
            }
        } catch (...) { finish(); throw; }
        finish();
    }
};
DNSProxy::DNSProxy(ProxyConfig config) : impl_(std::make_unique<Impl>(std::move(config))) {}
DNSProxy::~DNSProxy() = default;
void DNSProxy::run(std::stop_token stop) { impl_->run(stop); }
DNSCacheStats DNSProxy::cacheStats() const {
    const auto value = impl_->cache.stats();
    return {value.hits,value.misses,value.entries};
}
}
