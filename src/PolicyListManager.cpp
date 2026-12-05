#include "dnsguard/PolicyListManager.hpp"
#include "dnsguard/AtomicFile.hpp"
#include "dnsguard/DNSProxy.hpp"
#include <algorithm>
#include <cctype>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <vector>

namespace dnsguard {
namespace {
std::string normalizeDomain(std::string_view input) {
    if (input.empty() || input.size()>253)
        throw std::invalid_argument("domain must contain 1 to 253 ASCII characters");
    std::string domain(input);
    if (domain.back()=='.') domain.pop_back();
    if (domain.empty() || domain.size()>253)
        throw std::invalid_argument("domain has an invalid length");
    std::size_t label_length=0;
    for (std::size_t i=0; i<domain.size(); ++i) {
        const auto value=static_cast<unsigned char>(domain[i]);
        if (value=='.') {
            if (label_length==0 || label_length>63)
                throw std::invalid_argument("domain contains an invalid label");
            label_length=0;
            continue;
        }
        if (!((value>='a' && value<='z') || (value>='A' && value<='Z') ||
              (value>='0' && value<='9') || value=='-' || value=='_'))
            throw std::invalid_argument("domain must use ASCII letters, digits, hyphens, or underscores");
        if (++label_length>63)
            throw std::invalid_argument("domain label exceeds 63 characters");
        domain[i]=static_cast<char>(std::tolower(value));
    }
    if (label_length==0) throw std::invalid_argument("domain has an empty final label");
    return domain;
}

std::string cleanRule(std::string line) {
    line=line.substr(0,line.find('#'));
    const auto first=line.find_first_not_of(" \t\r");
    if (first==std::string::npos) return {};
    line=line.substr(first,line.find_last_not_of(" \t\r")-first+1);
    if (line.starts_with("*.")) line.erase(0,2);
    if (!line.empty() && line.back()=='.') line.pop_back();
    std::transform(line.begin(),line.end(),line.begin(),
        [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return line;
}

std::vector<std::string> readLines(const std::filesystem::path& path) {
    std::error_code error;
    const auto size=std::filesystem::file_size(path,error);
    if (error || size>max_domain_list_bytes)
        throw std::runtime_error("UI policy list is unavailable or exceeds its size limit");
    std::ifstream input(path,std::ios::binary);
    if (!input) throw std::runtime_error("cannot read UI policy list");
    std::string text((std::istreambuf_iterator<char>(input)),{});
    if (input.bad()) throw std::runtime_error("failed while reading UI policy list");
    std::vector<std::string> lines;
    std::size_t start=0;
    while (start<text.size()) {
        const auto end=text.find('\n',start);
        auto line=text.substr(start,end==std::string::npos ? end : end-start);
        if (!line.empty() && line.back()=='\r') line.pop_back();
        lines.push_back(std::move(line));
        if (end==std::string::npos) break;
        start=end+1;
    }
    return lines;
}

std::string updatedText(const std::vector<std::string>& current,
                        const std::string& domain, bool add) {
    std::vector<std::string> next;
    next.reserve(current.size()+1);
    bool found=false;
    for (const auto& line : current) {
        const auto rule=cleanRule(line);
        if (rule==domain && !line.substr(line.find_first_not_of(" \t\r")).starts_with("*.")) {
            if (add && !found) next.push_back(line);
            found=true;
        } else {
            next.push_back(line);
        }
    }
    if (add && !found) next.push_back(domain);
    std::string result;
    for (const auto& line : next) {
        result+=line;
        result+='\n';
    }
    return result;
}

std::string listText(const std::vector<std::string>& lines) {
    std::string result;
    for (const auto& line : lines) {
        result+=line;
        result+='\n';
    }
    return result;
}

bool hasBroaderAllowRule(const std::vector<std::string>& rules,
                         const std::string& domain) {
    for (const auto& line : rules) {
        const auto clean=cleanRule(line);
        if (clean.empty() || clean==domain) continue;
        if (domain.ends_with("."+clean)) return true;
    }
    return false;
}

void requireUiPaths(const ProxyConfig& config, const std::filesystem::path& config_path) {
    const auto ui_directory=std::filesystem::weakly_canonical(
        config_path.parent_path()/"ui");
    const auto expected_block=ui_directory/"blocked.txt";
    const auto expected_allow=ui_directory/"allowed.txt";
    if (config.blocklist_path!=expected_block || config.allowlist_path!=expected_allow)
        throw std::runtime_error(
            "service config must use ui\\blocked.txt and ui\\allowed.txt for UI-managed rules");
}

void replaceTwoLists(const std::filesystem::path& first_path,
                     const std::string& first_original,
                     const std::string& first_updated,
                     const std::filesystem::path& second_path,
                     const std::string& second_original,
                     const std::string& second_updated) {
    if (first_updated==first_original && second_updated==second_original) return;
    if (first_updated==first_original) {
        writeFileAtomically(second_path,second_updated);
        return;
    }
    if (second_updated==second_original) {
        writeFileAtomically(first_path,first_updated);
        return;
    }
    writeFileAtomically(first_path,first_updated);
    try {
        writeFileAtomically(second_path,second_updated);
    } catch (const std::exception& commit_error) {
        try {
            writeFileAtomically(first_path,first_original);
        } catch (const std::exception& rollback_error) {
            throw std::runtime_error(
                std::string("policy update failed: ")+commit_error.what()+
                "; restoring the first list also failed: "+rollback_error.what());
        }
        throw;
    }
}
}

void applyDomainRule(const std::filesystem::path& config_path,
                     std::string_view input,
                     DomainRuleChange change) {
    const auto domain=normalizeDomain(input);
    const auto config=loadProxyConfig(config_path);
    requireUiPaths(config,config.config_path);
    const auto blocked=readLines(config.blocklist_path);
    const auto allowed=readLines(config.allowlist_path);
    if (change==DomainRuleChange::block && hasBroaderAllowRule(allowed,domain))
        throw std::runtime_error("a broader allow rule takes precedence; remove it before blocking this domain");
    const auto original_blocked=listText(blocked);
    const auto original_allowed=listText(allowed);
    const auto next_blocked=updatedText(blocked,domain,change==DomainRuleChange::block);
    const auto next_allowed=updatedText(allowed,domain,change==DomainRuleChange::allow);
    if (change==DomainRuleChange::block) {
        replaceTwoLists(config.blocklist_path,original_blocked,next_blocked,
                        config.allowlist_path,original_allowed,next_allowed);
    } else {
        replaceTwoLists(config.allowlist_path,original_allowed,next_allowed,
                        config.blocklist_path,original_blocked,next_blocked);
    }
}
}
