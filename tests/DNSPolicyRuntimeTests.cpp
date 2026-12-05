#include "dnsguard/PolicyRuntime.hpp"
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <system_error>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

namespace {
void check(bool condition) {
    if (!condition) throw std::runtime_error("policy runtime test failed");
}
}

int main() {
    namespace fs=std::filesystem;
    const fs::path directory="dnsguard-policy-test";
    std::error_code error;
    fs::remove_all(directory,error);
    fs::create_directories(directory,error);
    dnsguard::PolicyRuntime runtime(directory/"policy.conf");

    dnsguard::PolicyState candidate;
    candidate.browser_chrome=true;
    candidate.browser_brave=true;
    candidate.browser_opera=true;
    candidate.disable_browser_doh=true;
    check(runtime.authorize(dnsguard::PolicyRole::viewer,dnsguard::PolicyAction::apply)==false);
    check(runtime.authorize(dnsguard::PolicyRole::operator_role,dnsguard::PolicyAction::apply)==true);
    const auto applied=runtime.apply(candidate,dnsguard::PolicyRole::operator_role);
    check(applied.epoch==1 && applied.version==1);
    check(applied.browser_chrome && applied.browser_brave && applied.browser_opera);
    check(applied.disable_browser_doh);
    check(!applied.https_interception);

    dnsguard::PolicyRuntime reopened(directory/"policy.conf");
    reopened.load();
    check(reopened.state().browser_brave && reopened.state().browser_opera);
    bool rollback_denied=false;
    try { reopened.rollback(dnsguard::PolicyRole::viewer); }
    catch (const std::runtime_error&) { rollback_denied=true; }
    check(rollback_denied);

    dnsguard::PolicyState interception=candidate;
    interception.https_interception=true;
    bool rejected=false;
    try { reopened.apply(interception,dnsguard::PolicyRole::administrator); }
    catch (const std::runtime_error&) { rejected=true; }
    check(rejected);

    auto changed=candidate;
    changed.browser_chrome=false;
    changed.browser_brave=false;
    changed.browser_opera=false;
    changed.browser_edge=true;
    const auto second=reopened.apply(changed,dnsguard::PolicyRole::administrator);
    check(second.version==2 && second.epoch==2 && second.browser_edge);

#ifdef _WIN32
    const auto state_path=directory/"policy.conf";
    HANDLE rollback_state_lock=CreateFileW(
        state_path.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,nullptr);
    check(rollback_state_lock!=INVALID_HANDLE_VALUE);
    bool rollback_commit_rejected=false;
    try { reopened.rollback(dnsguard::PolicyRole::administrator); }
    catch (const std::system_error& failure) {
        rollback_commit_rejected=failure.code().value()==ERROR_SHARING_VIOLATION ||
                                 failure.code().value()==ERROR_ACCESS_DENIED;
    }
    CloseHandle(rollback_state_lock);
    check(rollback_commit_rejected);
    check(reopened.state().version==2 && reopened.state().browser_edge);
    reopened.load();
    check(reopened.state().version==2 && reopened.state().browser_edge);
#endif

    const auto rolled_back=reopened.rollback(dnsguard::PolicyRole::administrator);
    check(rolled_back.version==3 && rolled_back.epoch==3);
    check(rolled_back.browser_chrome && rolled_back.browser_brave &&
          rolled_back.browser_opera && !rolled_back.browser_edge);
    dnsguard::PolicyRuntime after_rollback(directory/"policy.conf");
    after_rollback.load();
    check(after_rollback.state().version==3 && after_rollback.state().epoch==3);
    check(after_rollback.state().browser_brave);
    bool repeated_rollback_rejected=false;
    try { after_rollback.rollback(dnsguard::PolicyRole::administrator); }
    catch (const std::runtime_error&) { repeated_rollback_rejected=true; }
    check(repeated_rollback_rejected);

#ifdef _WIN32
    auto next_candidate=after_rollback.state();
    next_candidate.browser_edge=true;
    check(after_rollback.apply(next_candidate,dnsguard::PolicyRole::administrator).version==4);
    const auto rollback_path=directory/"policy.conf.rollback";
    HANDLE rollback_lock=CreateFileW(rollback_path.c_str(),GENERIC_READ,FILE_SHARE_READ,
                                     nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
    check(rollback_lock!=INVALID_HANDLE_VALUE);
    bool cleanup_reported=false;
    try { after_rollback.rollback(dnsguard::PolicyRole::administrator); }
    catch (const std::system_error& failure) {
        cleanup_reported=std::string(failure.what()).find("rollback committed")!=std::string::npos;
    }
    CloseHandle(rollback_lock);
    check(cleanup_reported);
    check(after_rollback.state().version==5 && !after_rollback.state().browser_edge);
    bool stale_rollback_rejected=false;
    try { after_rollback.rollback(dnsguard::PolicyRole::administrator); }
    catch (const std::runtime_error&) { stale_rollback_rejected=true; }
    check(stale_rollback_rejected);

    HANDLE state_lock=CreateFileW(state_path.c_str(),GENERIC_READ,FILE_SHARE_READ,
                                  nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
    check(state_lock!=INVALID_HANDLE_VALUE);
    auto cannot_commit=after_rollback.state();
    cannot_commit.browser_edge=true;
    bool replacement_rejected=false;
    try { after_rollback.persist(cannot_commit); }
    catch (const std::system_error& failure) {
        replacement_rejected=failure.code().value()==ERROR_SHARING_VIOLATION ||
                             failure.code().value()==ERROR_ACCESS_DENIED;
    }
    CloseHandle(state_lock);
    check(replacement_rejected);
    check(!after_rollback.state().browser_edge);
    after_rollback.load();
    check(after_rollback.state().version==5 && !after_rollback.state().browser_edge);
    for (const auto& entry : fs::directory_iterator(directory))
        check(entry.path().filename().string().find("policy.conf.tmp-")!=0);
#endif

    fs::remove_all(directory,error);
    return 0;
}
