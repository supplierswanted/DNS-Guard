#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "dnsguard/WindowsServiceControl.hpp"
#include <iostream>
#include <stdexcept>
#include <string>
#include <system_error>

namespace {
void check(bool value, const char* message) {
    if (!value) throw std::runtime_error(message);
}

void run() {
    bool rejected_empty_name = false;
    try { (void)dnsguard::WindowsServiceControl(L""); }
    catch (const std::invalid_argument&) { rejected_empty_name = true; }
    check(rejected_empty_name,"empty service name was accepted");
    bool rejected_embedded_null = false;
    try { (void)dnsguard::WindowsServiceControl(std::wstring(L"Guard\0Other",11)); }
    catch (const std::invalid_argument&) { rejected_embedded_null = true; }
    check(rejected_embedded_null,"service name with an embedded null was accepted");

    const auto unique_name = L"DNSGuard-UI-Test-" + std::to_wstring(GetTickCount64());
    dnsguard::WindowsServiceControl control(unique_name);
    bool reported_missing_service = false;
    try { (void)control.query(); }
    catch (const std::system_error& error) {
        reported_missing_service = error.code().value() ==
            static_cast<int>(ERROR_SERVICE_DOES_NOT_EXIST);
    }
    check(reported_missing_service,"missing service error was not surfaced");
}
}

int main() {
    try {
        run();
        std::cout << "Windows service controller validation passed without changing a service.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Windows service controller test failed: " << error.what() << '\n';
        return 1;
    }
}
