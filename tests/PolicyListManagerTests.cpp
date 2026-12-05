#include "dnsguard/DNSProxy.hpp"
#include "dnsguard/PolicyListManager.hpp"
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <system_error>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

namespace {
void verify(bool condition, int line) {
    if (!condition)
        throw std::runtime_error("policy list manager test failed at line "+std::to_string(line));
}
#define check(condition) verify((condition),__LINE__)

void writeText(const std::filesystem::path& path, const std::string& text) {
    std::ofstream output(path,std::ios::binary|std::ios::trunc);
    if (!output) throw std::runtime_error("failed to create test file");
    output << text;
    if (!output) throw std::runtime_error("failed to write test file");
}

dnsguard::Name toName(const std::string& domain) {
    dnsguard::Name name;
    std::size_t start=0;
    while (start<domain.size()) {
        const auto end=domain.find('.',start);
        const auto length=(end==std::string::npos ? domain.size() : end)-start;
        name.wire.push_back(static_cast<std::uint8_t>(length));
        for (std::size_t i=start; i<start+length; ++i)
            name.wire.push_back(static_cast<std::uint8_t>(domain[i]));
        if (end==std::string::npos) break;
        start=end+1;
    }
    name.wire.push_back(0);
    return name;
}

dnsguard::DNSDomainListAssessment assess(const dnsguard::ProxyConfig& config,
                                         const std::string& domain) {
    dnsguard::DNSQueryObservation observation{
        .name=toName(domain),
        .question_type=1,
        .question_class=1,
        .captured_at={},
        .transport=dnsguard::DNSTransport::udp,
        .source={dnsguard::IPv4{127,0,0,1},53000}
    };
    const auto result=dnsguard::evaluateDNSDomainLists(observation,config.lists);
    const auto* assessment=std::get_if<dnsguard::DNSDomainListAssessment>(&result);
    if (!assessment) throw std::runtime_error("loaded policy could not be evaluated");
    return *assessment;
}

struct TestDirectory {
    std::filesystem::path path;
    ~TestDirectory() {
        std::error_code error;
        std::filesystem::remove_all(path,error);
    }
};
}

int main() try {
    namespace fs=std::filesystem;
    const auto unique=std::chrono::steady_clock::now().time_since_epoch().count();
    TestDirectory directory{fs::temp_directory_path()/
        ("dnsguard-policy-list-test-"+std::to_string(unique))};
    fs::create_directories(directory.path/"ui");
    writeText(directory.path/"ui"/"blocked.txt","");
    writeText(directory.path/"ui"/"allowed.txt","");
    writeText(directory.path/"feeds.txt","");
    const auto config_path=directory.path/"guard.conf";
    writeText(config_path,
        "listen_ipv4=127.0.0.1\n"
        "listen_port=5353\n"
        "upstream_ipv4=127.0.0.1\n"
        "upstream_port=53\n"
        "blocklist=ui/blocked.txt\n"
        "allowlist=ui/allowed.txt\n"
        "feedlist=feeds.txt\n");

    dnsguard::applyDomainRule(config_path,"Ads.Example.",
                              dnsguard::DomainRuleChange::block);
    auto config=dnsguard::loadProxyConfig(config_path);
    auto blocked=assess(config,"sub.ads.example");
    check(blocked.denied.has_value() && !blocked.allowed.has_value());

    dnsguard::applyDomainRule(config_path,"ads.example",
                              dnsguard::DomainRuleChange::allow);
    config=dnsguard::loadProxyConfig(config_path);
    auto allowed=assess(config,"ads.example");
    check(allowed.allowed.has_value() && !allowed.denied.has_value());

    writeText(directory.path/"ui"/"allowed.txt","example.net\n");
    bool broader_allow_rejected=false;
    try {
        dnsguard::applyDomainRule(config_path,"sub.example.net",
                                  dnsguard::DomainRuleChange::block);
    } catch (const std::runtime_error&) {
        broader_allow_rejected=true;
    }
    check(broader_allow_rejected);
    check(fs::file_size(directory.path/"ui"/"blocked.txt")==0);

    bool invalid_domain_rejected=false;
    try {
        dnsguard::applyDomainRule(config_path,"bad..example",
                                  dnsguard::DomainRuleChange::block);
    } catch (const std::invalid_argument&) {
        invalid_domain_rejected=true;
    }
    check(invalid_domain_rejected);

#ifdef _WIN32
    writeText(directory.path/"ui"/"allowed.txt","rollback.example\n");
    const auto allowed_path=directory.path/"ui"/"allowed.txt";
    HANDLE lock=CreateFileW(allowed_path.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,
                            OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
    check(lock!=INVALID_HANDLE_VALUE);
    bool commit_failed=false;
    try {
        dnsguard::applyDomainRule(config_path,"rollback.example",
                                  dnsguard::DomainRuleChange::block);
    } catch (const std::system_error&) {
        commit_failed=true;
    }
    CloseHandle(lock);
    check(commit_failed);
    std::ifstream allowed_file(directory.path/"ui"/"allowed.txt",std::ios::binary);
    const std::string allowed_text((std::istreambuf_iterator<char>(allowed_file)),{});
    check(allowed_text=="rollback.example\n");
    check(fs::file_size(directory.path/"ui"/"blocked.txt")==0);
#endif
    return 0;
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
