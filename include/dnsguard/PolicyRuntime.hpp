#pragma once
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace dnsguard {

enum class PolicyRole : std::uint8_t {
    viewer,
    operator_role,
    administrator
};

enum class PolicyAction : std::uint8_t {
    read,
    apply,
    rollback
};

struct PolicyState {
    std::uint32_t version = 0;
    std::uint64_t epoch = 0;
    bool browser_chrome = false;
    bool browser_edge = false;
    bool browser_firefox = false;
    bool browser_brave = false;
    bool browser_opera = false;
    bool disable_browser_doh = false;
    bool https_interception = false;
};

class PolicyRuntime {
public:
    explicit PolicyRuntime(std::filesystem::path state_path);

    [[nodiscard]] PolicyState state() const;
    [[nodiscard]] bool authorize(PolicyRole role, PolicyAction action) const;

    PolicyState apply(const PolicyState& candidate, PolicyRole role);
    PolicyState rollback(PolicyRole role);
    void persist(const PolicyState& state);
    void load();

private:
    std::filesystem::path state_path_;
    std::filesystem::path rollback_path_;
    PolicyState state_;
};

[[nodiscard]] std::vector<std::uint8_t> sha256File(const std::filesystem::path& path);
[[nodiscard]] std::string sha256Hex(const std::vector<std::uint8_t>& digest);
}
