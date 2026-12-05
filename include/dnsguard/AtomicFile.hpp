#pragma once

#include <filesystem>
#include <string_view>

namespace dnsguard {
void writeFileAtomically(const std::filesystem::path& path, std::string_view contents);
}
