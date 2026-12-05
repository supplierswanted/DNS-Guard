#include "dnsguard/DNSProxy.hpp"
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>

using namespace dnsguard;

static void check(bool value, const char* message) {
    if (!value) { std::cerr << message << '\n'; std::exit(1); }
}

static std::filesystem::path makeConfig(const std::string& body) {
    const auto dir = std::filesystem::temp_directory_path() / "dnsguard-config-tests";
    std::filesystem::create_directories(dir);
    const auto path = dir / "proxy.conf";
    std::ofstream(path, std::ios::binary) << body;
    return path;
}

static void rejects(const std::string& body, const char* message) {
    try {
        (void)loadProxyConfig(makeConfig(body));
    } catch (const std::runtime_error&) {
        return;
    }
    check(false, message);
}

int main() {
    const auto valid = loadProxyConfig(makeConfig(
        "upstream_ipv4=127.0.0.1\nupstream_port=5354\n"));
    check(valid.upstream_ipv4 == "127.0.0.1" && valid.upstream_port == 5354,
          "valid backend endpoint was rejected");
    const auto lan = loadProxyConfig(makeConfig(
        "listen_ipv4=192.168.1.4\nlisten_port=5354\nallow_lan=1\n"
        "allowed_clients=192.168.1.0/24\nupstream_ipv4=127.0.0.1\n"));
    check(lan.allow_lan && lan.allowed_clients == "192.168.1.0/24",
          "valid LAN ACL was rejected");
    const auto multi = loadProxyConfig(makeConfig(
        "listen_ipv4=192.168.1.4\nlisten_port=5354\nallow_lan=1\n"
        "allowed_clients=192.168.1.0/24,192.168.56.0/24\nupstream_ipv4=127.0.0.1\n"));
    check(multi.allowed_clients.find(",") != std::string::npos,
          "multiple LAN CIDRs were rejected");
    rejects("listen_ipv4=192.168.1.4\nallow_lan=1\nupstream_ipv4=1.1.1.1\n",
            "LAN listener without client ACL was accepted");
    rejects("listen_ipv4=192.168.1.4\nallow_lan=1\nallowed_clients=192.168.1.0/33\n"
            "upstream_ipv4=1.1.1.1\n", "invalid LAN ACL was accepted");
    rejects("listen_ipv4=192.168.1.4\nallow_lan=1\nallowed_clients=192.168.1.0/24,invalid\n"
            "upstream_ipv4=1.1.1.1\n", "invalid multi-subnet ACL was accepted");
    const auto lan6 = loadProxyConfig(makeConfig(
        "listen_ipv6=2001:db8::1\nlisten_ipv6_port=5355\nallow_lan=1\n"
        "allowed_clients_ipv6=2001:db8::/64,fd00::/8\nupstream_ipv4=1.1.1.1\n"));
    check(lan6.listen_ipv6 == "2001:db8::1" &&
          lan6.allowed_clients_ipv6.find(",") != std::string::npos, "valid IPv6 LAN ACL was rejected");
    rejects("listen_ipv6=2001:db8::1\nlisten_ipv6_port=5355\nallow_lan=1\n"
            "upstream_ipv4=1.1.1.1\n", "IPv6 LAN listener without ACL was accepted");
    rejects("upstream_port=5353\n", "missing backend endpoint was accepted");
    rejects("upstream_ipv4=127.0.0.1\nupstream_port=0\n",
            "invalid backend port was accepted");
    rejects("upstream_ipv4=999.1.1.1\nupstream_port=53\n",
            "invalid backend address was accepted");
    rejects("listen_ipv4=127.0.0.1\nlisten_port=5353\n"
            "upstream_ipv4=127.0.0.1\nupstream_port=5353\n",
            "forwarding loop endpoint was accepted");
    rejects("upstream_ipv4=127.0.0.1\nupstream_port=5353\n"
            "upstream_ipv4=1.1.1.1\n",
            "duplicate backend endpoint key was accepted");
    return 0;
}
