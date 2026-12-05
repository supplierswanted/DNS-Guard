#include "dnsguard/DNSProxy.hpp"
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>

namespace {
void check(bool value) {
    if (!value) throw std::runtime_error("large list check failed");
}
}

int main() {
    const auto path = std::filesystem::temp_directory_path() /
        ("dns_guard_large_list_" + std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count()));
    std::filesystem::create_directory(path);
    try {
        const auto feed = path / "feed.txt";
        const auto config = path / "proxy.conf";
        {
            std::ofstream out(feed);
            for (unsigned i = 0; i < 40000; ++i) out << "site" << i << ".example\n";
            out << "SITE39999.EXAMPLE\n";
        }
        {
            std::ofstream out(config);
            out << "upstream_ipv4=127.0.0.1\nfeedlist=feed.txt\n";
        }
        const auto loaded = dnsguard::loadProxyConfig(config);
        check(loaded.lists.denied.size() == 40000);
        check(!dnsguard::validateDNSDomainListsConfig(loaded.lists));
        {
            std::ofstream out(feed,std::ios::app);
            out << "bad..example\n";
        }
        bool rejected = false;
        try { (void)dnsguard::loadProxyConfig(config); }
        catch (const std::runtime_error&) { rejected = true; }
        check(rejected);
        {
            std::ofstream out(path / "doh.conf");
            out << "listen_ipv4=127.0.0.1\nlisten_port=5354\n"
                   "upstream_transport=doh\n"
                   "doh_url=https://dns.example/dns-query\n";
        }
        {
            const auto doh = dnsguard::loadProxyConfig(path / "doh.conf");
            check(doh.upstream_transport == dnsguard::DNSUpstreamTransport::doh);
            check(doh.doh_url == "https://dns.example/dns-query");
        }
        {
            std::ofstream out(path / "dot.conf");
            out << "upstream_transport=dot\n";
        }
        rejected=false;
        try { (void)dnsguard::loadProxyConfig(path / "dot.conf"); }
        catch (const std::runtime_error&) { rejected=true; }
        check(rejected);
        std::filesystem::resize_file(feed,dnsguard::max_domain_list_bytes + 1);
        rejected = false;
        try { (void)dnsguard::loadProxyConfig(config); }
        catch (const std::runtime_error&) { rejected = true; }
        check(rejected);
        {
            std::ofstream out(feed,std::ios::trunc);
            out << "recovered.example\n";
        }
        check(dnsguard::loadProxyConfig(config).lists.denied.size() == 1);
        {
            std::ofstream out(path / "adult.txt");
            out << "adult.example\n*.members.example\n";
        }
        {
            std::ofstream out(config,std::ios::app);
            out << "category_adult=adult.txt\n";
        }
        const auto categorized = dnsguard::loadProxyConfig(config);
        const auto adult = static_cast<std::size_t>(dnsguard::DNSCategory::adult);
        check(categorized.categories[adult].exact.size() == 1);
        check(categorized.categories[adult].wildcards.size() == 1);
        {
            std::ofstream out(config,std::ios::app);
            out << "category_unknown=adult.txt\n";
        }
        rejected = false;
        try { (void)dnsguard::loadProxyConfig(config); }
        catch (const std::runtime_error&) { rejected = true; }
        check(rejected);
        std::filesystem::remove_all(path);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        std::filesystem::remove_all(path);
        return 1;
    }
}
