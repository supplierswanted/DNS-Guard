#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace dnsguard {

struct ProxyConfig;

struct DNSProbeResult {
    std::uint16_t response_code;
    std::size_t answer_count;
    bool truncated;
    bool has_null_ipv4_answer;
};

[[nodiscard]] DNSProbeResult queryConfiguredListener(
    const ProxyConfig& config,
    std::string_view domain,
    unsigned timeout_ms = 1500);

}
