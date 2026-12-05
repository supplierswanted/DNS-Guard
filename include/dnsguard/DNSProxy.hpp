#pragma once
#include "DNSDomainLists.hpp"
#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <stop_token>
#include <string>

namespace dnsguard {
struct DNSCacheStats { std::uint64_t hits, misses; std::size_t entries; };
enum class BlockResponse { refused, nxdomain, null_ip };
enum class DNSUpstreamTransport { udp, tcp, doh, dot };
enum class DNSCategory : std::size_t {
    malware, phishing, ads_trackers, adult, social_media, gambling,
    newly_registered, cryptomining, count
};
inline constexpr std::size_t dns_category_count = static_cast<std::size_t>(DNSCategory::count);
struct DNSCategoryList {
    std::vector<Name> exact, wildcards;
};
struct ProxyConfig {
    std::string listen_ipv4 = "127.0.0.1";
    std::uint16_t listen_port = 5353;
    bool allow_lan = false;
    std::string allowed_clients;
    std::string upstream_ipv4;
    std::uint16_t upstream_port = 53;
    std::string secondary_upstream_ipv4;
    std::uint16_t secondary_upstream_port = 53;
    DNSUpstreamTransport upstream_transport = DNSUpstreamTransport::udp;
    // HTTPS URI for RFC 8484. Hostname and certificate verification are delegated
    // to the operating system's WinHTTP implementation.
    std::string doh_url;
    bool rebind_protection = false;
    BlockResponse block_response = BlockResponse::refused;
    unsigned timeout_ms = 2000, workers = 4, queue_capacity = 64;
    DNSDomainListsConfig lists{};
    std::array<DNSCategoryList,dns_category_count> categories{};
    std::array<std::filesystem::path,dns_category_count> category_paths{};
    // Optional second listener; non-loopback binding requires an IPv6 client ACL.
    std::string listen_ipv6 = "::1";
    std::uint16_t listen_ipv6_port = 0;
    std::string allowed_clients_ipv6;
    // Set by loadProxyConfig; direct in-memory configurations remain static.
    std::filesystem::path config_path, blocklist_path, allowlist_path, feedlist_path;
};
[[nodiscard]] ProxyConfig loadProxyConfig(const std::filesystem::path& path);
class DNSProxy {
public:
    explicit DNSProxy(ProxyConfig config);
    ~DNSProxy();
    DNSProxy(const DNSProxy&) = delete;
    DNSProxy& operator=(const DNSProxy&) = delete;
    // One-shot event loop. Call on one thread and join it before destruction.
    void run(std::stop_token stop);
    [[nodiscard]] DNSCacheStats cacheStats() const;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}
