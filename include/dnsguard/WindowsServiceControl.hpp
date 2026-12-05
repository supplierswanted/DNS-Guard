#pragma once

#include <chrono>
#include <cstdint>
#include <string>

namespace dnsguard {
enum class WindowsServiceState : std::uint8_t {
    stopped,
    start_pending,
    stop_pending,
    running,
    continue_pending,
    pause_pending,
    paused,
    unknown
};

struct WindowsServiceSnapshot {
    WindowsServiceState state;
    std::uint32_t win32_exit_code;
    std::uint32_t service_exit_code;
};

class WindowsServiceControl {
public:
    explicit WindowsServiceControl(std::wstring service_name = L"RogerfabDNSGuard");

    [[nodiscard]] WindowsServiceSnapshot query() const;
    [[nodiscard]] WindowsServiceSnapshot start(
        std::chrono::milliseconds timeout = std::chrono::seconds(30)) const;
    [[nodiscard]] WindowsServiceSnapshot stop(
        std::chrono::milliseconds timeout = std::chrono::seconds(30)) const;

private:
    std::wstring service_name_;
};
}
