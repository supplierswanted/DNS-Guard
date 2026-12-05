#pragma once

#include <filesystem>
#include <string_view>

namespace dnsguard {

enum class DomainRuleChange {
    block,
    allow
};

void applyDomainRule(const std::filesystem::path& config_path,
                     std::string_view domain,
                     DomainRuleChange change);

}
