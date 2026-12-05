cmake_minimum_required(VERSION 3.20)
project(RogerfabDNSGuard VERSION 4.3.7 LANGUAGES CXX)
option(DNS_SANITIZE "Enable ASan (and UBSan on GNU-style toolchains)" OFF)
option(DNS_FUZZ "Build a coverage-instrumented libFuzzer executable" OFF)
option(DNS_BENCHMARKS "Build isolated profiling/benchmark executables" OFF)
option(DNS_MONITOR_LIVE_TEST "Enable live Windows DNS Client monitoring test" OFF)
option(DNS_BROWSER_LIVE_TEST "Enable opt-in live browser DNS monitoring test" OFF)
find_package(Threads REQUIRED)

set(core_sources
    src/DNSDomainLists.cpp
    src/PolicyRuntime.cpp
    src/DNSLabelHeuristic.cpp
    src/DNSQueryRateMonitor.cpp
    src/DNSTrafficCollector.cpp
    src/DNSName.cpp
    src/DNSHeaderParser.cpp
    src/DNSNameDecoder.cpp
    src/DNSRecordParser.cpp
    src/DNSMessageParser.cpp)

function(dns_settings target)
    target_compile_features(${target} PUBLIC cxx_std_20)
    set_target_properties(${target} PROPERTIES CXX_EXTENSIONS OFF)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /permissive-)
        if(DNS_SANITIZE)
            target_compile_options(${target} PRIVATE /fsanitize=address /Z7)
            target_link_options(${target} PUBLIC /INCREMENTAL:NO /DEBUG)
        endif()
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion)
        if(DNS_SANITIZE)
            target_compile_options(${target} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all)
            target_link_options(${target} PUBLIC -fsanitize=address,undefined)
        endif()
    endif()
endfunction()

add_library(dnsguard STATIC ${core_sources})
target_include_directories(dnsguard PUBLIC include)
target_link_libraries(dnsguard PUBLIC Threads::Threads)
if(WIN32)
    target_link_libraries(dnsguard PUBLIC bcrypt)
endif()
dns_settings(dnsguard)

add_library(dnsproxy STATIC src/DNSProxy.cpp src/DNSProxyConfig.cpp src/DNSResponseCache.cpp
                            src/PolicyListManager.cpp src/DNSProbe.cpp)
target_link_libraries(dnsproxy PUBLIC dnsguard)
dns_settings(dnsproxy)
if(WIN32)
    target_link_libraries(dnsproxy PUBLIC ws2_32 bcrypt winhttp)
endif()
add_executable(dns_guard app/DNSGuardMain.cpp)
target_link_libraries(dns_guard PRIVATE dnsproxy)
dns_settings(dns_guard)
if(WIN32)
    target_link_libraries(dns_guard PRIVATE advapi32)
    add_library(dns_windows_service_control STATIC src/WindowsServiceControl.cpp)
    target_include_directories(dns_windows_service_control PUBLIC include)
    target_link_libraries(dns_windows_service_control PUBLIC advapi32)
    dns_settings(dns_windows_service_control)
    add_executable(dns_monitor app/DNSMonitorMain.cpp)
    target_link_libraries(dns_monitor PRIVATE dnsproxy wevtapi)
    dns_settings(dns_monitor)
    if(MINGW)
        target_link_options(dns_guard PRIVATE -municode)
        target_link_options(dns_monitor PRIVATE -municode)
    endif()
endif()

if(DNS_BENCHMARKS)
    add_executable(dns_component_bench bench/component-performance.cpp)
    target_link_libraries(dns_component_bench PRIVATE dnsguard)
    dns_settings(dns_component_bench)
    add_executable(dns_allocation_probe bench/proxy-allocation.cpp)
    target_link_libraries(dns_allocation_probe PRIVATE dnsproxy)
    dns_settings(dns_allocation_probe)
    add_executable(dns_loopback_bench bench/proxy-latency.cpp)
    dns_settings(dns_loopback_bench)
    if(WIN32)
        target_link_libraries(dns_loopback_bench PRIVATE ws2_32)
    endif()
    add_executable(dns_network_load_bench bench/proxy-network-load.cpp)
    dns_settings(dns_network_load_bench)
    if(WIN32)
        target_link_libraries(dns_network_load_bench PRIVATE ws2_32)
    endif()
endif()

if(CMAKE_SOURCE_DIR STREQUAL PROJECT_SOURCE_DIR)
    include(CTest)
    if(BUILD_TESTING)
        add_executable(dns_tests tests/DNSParserTests.cpp)
        target_link_libraries(dns_tests PRIVATE dnsguard)
        dns_settings(dns_tests)
        add_executable(dns_allocation_tests tests/DNSAllocationTests.cpp)
        target_link_libraries(dns_allocation_tests PRIVATE dnsguard)
        dns_settings(dns_allocation_tests)
        add_executable(dns_cache_tests tests/DNSResponseCacheTests.cpp)
        target_include_directories(dns_cache_tests PRIVATE src)
        target_link_libraries(dns_cache_tests PRIVATE dnsproxy)
        dns_settings(dns_cache_tests)
        add_executable(dns_proxy_config_tests tests/DNSProxyConfigTests.cpp)
        target_link_libraries(dns_proxy_config_tests PRIVATE dnsproxy)
        dns_settings(dns_proxy_config_tests)
        add_executable(dns_policy_tests tests/DNSPolicyRuntimeTests.cpp)
        target_link_libraries(dns_policy_tests PRIVATE dnsguard)
        dns_settings(dns_policy_tests)
        add_executable(dns_policy_list_tests tests/PolicyListManagerTests.cpp)
        target_link_libraries(dns_policy_list_tests PRIVATE dnsproxy)
        dns_settings(dns_policy_list_tests)
        add_executable(dns_large_list_tests tests/DNSLargeListTests.cpp)
        target_link_libraries(dns_large_list_tests PRIVATE dnsproxy)
        dns_settings(dns_large_list_tests)
        add_executable(dns_proxy_loopback_tests tests/DNSProxyLoopbackTests.cpp)
        target_link_libraries(dns_proxy_loopback_tests PRIVATE dnsproxy)
        dns_settings(dns_proxy_loopback_tests)
        add_test(NAME allocation COMMAND dns_allocation_tests)
        add_test(NAME cache COMMAND dns_cache_tests)
        add_test(NAME proxy_config COMMAND dns_proxy_config_tests)
        add_test(NAME large_list COMMAND dns_large_list_tests)
        add_test(NAME policy_runtime COMMAND dns_policy_tests)
        add_test(NAME policy_list_manager COMMAND dns_policy_list_tests)
        if(NOT WIN32)
            add_test(NAME proxy_loopback_core COMMAND dns_proxy_loopback_tests)
            set_tests_properties(proxy_loopback_core PROPERTIES TIMEOUT 20)
        endif()
        add_test(NAME check_config COMMAND dns_guard
                 "${CMAKE_CURRENT_SOURCE_DIR}/config/loopback.conf" --check-config)
        add_test(NAME check_lan_config COMMAND dns_guard
                 "${CMAKE_CURRENT_SOURCE_DIR}/config/lan.example.conf" --check-config)
        add_test(NAME check_lan_ipv6_config COMMAND dns_guard
                 "${CMAKE_CURRENT_SOURCE_DIR}/config/lan-ipv6.example.conf" --check-config)
        if(WIN32)
            add_executable(dns_windows_service_control_tests tests/WindowsServiceControlTests.cpp)
            target_link_libraries(dns_windows_service_control_tests PRIVATE dns_windows_service_control)
            dns_settings(dns_windows_service_control_tests)
            add_test(NAME windows_service_control COMMAND dns_windows_service_control_tests)
            add_test(NAME category_update COMMAND powershell.exe -NoProfile -ExecutionPolicy Bypass
                     -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/DNSCategoryUpdate.ps1"
                     -Executable $<TARGET_FILE:dns_guard>)
            add_test(NAME proxy_native COMMAND powershell.exe -NoProfile -ExecutionPolicy Bypass
                     -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/DNSProxyNative.ps1"
                     -Executable $<TARGET_FILE:dns_guard>)
            set_tests_properties(proxy_native PROPERTIES TIMEOUT 30)
            add_test(NAME proxy_integration COMMAND powershell.exe -NoProfile -ExecutionPolicy Bypass
                     -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/DNSProxyIntegration.ps1"
                     -Executable $<TARGET_FILE:dns_guard>)
            set_tests_properties(proxy_integration PROPERTIES TIMEOUT 45)
            add_test(NAME blocklist_update COMMAND powershell.exe -NoProfile -ExecutionPolicy Bypass
                     -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/DNSBlocklistUpdate.ps1")
            add_test(NAME windows_manager COMMAND powershell.exe -NoProfile -ExecutionPolicy Bypass
                     -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/DNSGuardManager.ps1")
            add_test(NAME windows_service_acl COMMAND powershell.exe -NoProfile -ExecutionPolicy Bypass
                     -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/DNSGuardServiceAcl.ps1")
            add_test(NAME windows_install_config COMMAND powershell.exe -NoProfile -ExecutionPolicy Bypass
                     -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/DNSGuardInstallConfig.ps1")
            set_tests_properties(blocklist_update windows_manager windows_service_acl windows_install_config
                                 PROPERTIES TIMEOUT 30)
            if(DNS_MONITOR_LIVE_TEST)
                add_test(NAME monitor_live COMMAND powershell.exe -NoProfile -ExecutionPolicy Bypass
                    -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/DNSMonitorLive.ps1"
                    $<TARGET_FILE:dns_monitor>
                    "${CMAKE_CURRENT_SOURCE_DIR}/config/loopback.conf")
                set_tests_properties(monitor_live PROPERTIES TIMEOUT 30)
            endif()
            if(DNS_BROWSER_LIVE_TEST)
                add_test(NAME browser_live COMMAND powershell.exe -NoProfile -ExecutionPolicy Bypass
                    -File "${CMAKE_CURRENT_SOURCE_DIR}/tests/DNSBrowserLive.ps1"
                    -MonitorExecutable $<TARGET_FILE:dns_monitor>
                    -Config "${CMAKE_CURRENT_SOURCE_DIR}/config/loopback.conf"
                    -AllowLiveNetworkRequest)
                set_tests_properties(browser_live PROPERTIES TIMEOUT 90)
            endif()
        endif()
        set_tests_properties(allocation PROPERTIES TIMEOUT 30)
        if(DNS_BENCHMARKS)
            add_test(NAME loopback_bench_help COMMAND dns_loopback_bench)
        endif()
        foreach(group errors header names records traffic policy rate heuristic malformed limits edns)
            add_test(NAME ${group} COMMAND dns_tests ${group})
        endforeach()
        add_test(NAME captures COMMAND dns_tests captures
                 "${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/resolver-dns.hex")
        set_tests_properties(errors header names records traffic policy rate heuristic
                             malformed limits edns captures PROPERTIES TIMEOUT 30)
    endif()
endif()

if(DNS_FUZZ)
    add_executable(dns_fuzz fuzz/DNSParserFuzzer.cpp ${core_sources})
    target_include_directories(dns_fuzz PRIVATE include)
    target_link_libraries(dns_fuzz PRIVATE Threads::Threads)
    if(WIN32)
        target_link_libraries(dns_fuzz PRIVATE bcrypt)
    endif()
    dns_settings(dns_fuzz)
    if(CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
        target_compile_options(dns_fuzz PRIVATE /fsanitize=fuzzer)
    elseif(CMAKE_CXX_COMPILER_ID MATCHES "Clang" AND NOT MSVC)
        target_compile_options(dns_fuzz PRIVATE -fsanitize=fuzzer)
        target_link_options(dns_fuzz PRIVATE -fsanitize=fuzzer)
    else()
        message(FATAL_ERROR "DNS_FUZZ requires MSVC or GNU-style Clang with libFuzzer")
    endif()
endif()
