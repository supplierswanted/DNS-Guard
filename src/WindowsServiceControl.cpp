#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "dnsguard/WindowsServiceControl.hpp"
#include <stdexcept>
#include <system_error>
#include <thread>
#include <utility>

namespace dnsguard {
namespace {
class ServiceHandle {
public:
    explicit ServiceHandle(SC_HANDLE handle = nullptr) : handle_(handle) {}
    ~ServiceHandle() {
        if (handle_) CloseServiceHandle(handle_);
    }
    ServiceHandle(const ServiceHandle&) = delete;
    ServiceHandle& operator=(const ServiceHandle&) = delete;
    ServiceHandle(ServiceHandle&& other) noexcept
        : handle_(std::exchange(other.handle_,nullptr)) {}
    ServiceHandle& operator=(ServiceHandle&& other) noexcept {
        if (this != &other) {
            if (handle_) CloseServiceHandle(handle_);
            handle_ = std::exchange(other.handle_,nullptr);
        }
        return *this;
    }
    [[nodiscard]] SC_HANDLE get() const { return handle_; }
private:
    SC_HANDLE handle_;
};

[[noreturn]] void throwLastError(const char* operation) {
    throw std::system_error(static_cast<int>(GetLastError()),std::system_category(),operation);
}

WindowsServiceState mapState(DWORD state) {
    switch (state) {
    case SERVICE_STOPPED: return WindowsServiceState::stopped;
    case SERVICE_START_PENDING: return WindowsServiceState::start_pending;
    case SERVICE_STOP_PENDING: return WindowsServiceState::stop_pending;
    case SERVICE_RUNNING: return WindowsServiceState::running;
    case SERVICE_CONTINUE_PENDING: return WindowsServiceState::continue_pending;
    case SERVICE_PAUSE_PENDING: return WindowsServiceState::pause_pending;
    case SERVICE_PAUSED: return WindowsServiceState::paused;
    default: return WindowsServiceState::unknown;
    }
}

ServiceHandle openService(const std::wstring& name, DWORD rights) {
    ServiceHandle manager(OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT));
    if (!manager.get()) throwLastError("OpenSCManagerW");
    ServiceHandle service(OpenServiceW(manager.get(),name.c_str(),rights));
    if (!service.get()) throwLastError("OpenServiceW");
    return service;
}

WindowsServiceSnapshot readStatus(SC_HANDLE service) {
    SERVICE_STATUS_PROCESS status{};
    DWORD bytes_needed = 0;
    if (!QueryServiceStatusEx(service,SC_STATUS_PROCESS_INFO,
            reinterpret_cast<LPBYTE>(&status),sizeof(status),&bytes_needed))
        throwLastError("QueryServiceStatusEx");
    return {
        mapState(status.dwCurrentState),
        status.dwWin32ExitCode,
        status.dwServiceSpecificExitCode
    };
}

WindowsServiceSnapshot waitForState(
    SC_HANDLE service,
    WindowsServiceState expected,
    std::chrono::milliseconds timeout) {
    if (timeout <= std::chrono::milliseconds::zero())
        throw std::invalid_argument("service wait timeout must be positive");
    const auto deadline = std::chrono::steady_clock::now()+timeout;
    for (;;) {
        const auto status = readStatus(service);
        if (status.state == expected) return status;
        if (expected == WindowsServiceState::running &&
            status.state == WindowsServiceState::stopped) {
            const auto code = status.win32_exit_code == ERROR_SERVICE_SPECIFIC_ERROR
                ? status.service_exit_code : status.win32_exit_code;
            if (code != NO_ERROR)
                throw std::system_error(static_cast<int>(code),std::system_category(),
                                        "service failed to start");
        }
        if (std::chrono::steady_clock::now() >= deadline)
            throw std::system_error(ERROR_TIMEOUT,std::system_category(),
                                    "timed out waiting for Windows service state");
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}
}

WindowsServiceControl::WindowsServiceControl(std::wstring service_name)
    : service_name_(std::move(service_name)) {
    if (service_name_.empty() || service_name_.find(L'\0') != std::wstring::npos)
        throw std::invalid_argument("Windows service name is empty or contains a null character");
}

WindowsServiceSnapshot WindowsServiceControl::query() const {
    auto service = openService(service_name_,SERVICE_QUERY_STATUS);
    return readStatus(service.get());
}

WindowsServiceSnapshot WindowsServiceControl::start(std::chrono::milliseconds timeout) const {
    auto service = openService(service_name_,SERVICE_QUERY_STATUS | SERVICE_START);
    const auto status = readStatus(service.get());
    if (status.state == WindowsServiceState::running) return status;
    if (status.state == WindowsServiceState::stopped) {
        if (!StartServiceW(service.get(),0,nullptr)) {
            const auto error = GetLastError();
            if (error != ERROR_SERVICE_ALREADY_RUNNING)
                throw std::system_error(static_cast<int>(error),std::system_category(),
                                        "StartServiceW");
        }
    } else if (status.state != WindowsServiceState::start_pending) {
        throw std::system_error(ERROR_SERVICE_CANNOT_ACCEPT_CTRL,std::system_category(),
                                "service is not ready to start");
    }
    return waitForState(service.get(),WindowsServiceState::running,timeout);
}

WindowsServiceSnapshot WindowsServiceControl::stop(std::chrono::milliseconds timeout) const {
    auto service = openService(service_name_,SERVICE_QUERY_STATUS | SERVICE_STOP);
    const auto status = readStatus(service.get());
    if (status.state == WindowsServiceState::stopped) return status;
    if (status.state != WindowsServiceState::stop_pending) {
        SERVICE_STATUS ignored{};
        if (!ControlService(service.get(),SERVICE_CONTROL_STOP,&ignored)) {
            const auto error = GetLastError();
            if (error != ERROR_SERVICE_NOT_ACTIVE)
                throw std::system_error(static_cast<int>(error),std::system_category(),
                                        "ControlService(SERVICE_CONTROL_STOP)");
        }
    }
    return waitForState(service.get(),WindowsServiceState::stopped,timeout);
}
}
