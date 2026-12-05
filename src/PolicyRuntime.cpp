#include "dnsguard/PolicyRuntime.hpp"
#include "dnsguard/AtomicFile.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <fstream>
#include <limits>
#include <random>
#include <stdexcept>
#include <system_error>
#include <unordered_map>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#pragma comment(lib,"bcrypt.lib")
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace dnsguard {

namespace {
std::uint32_t u32(const std::unordered_map<std::string,std::string>& values,
                  const std::string& key, std::uint32_t fallback) {
    const auto found=values.find(key);
    if (found==values.end()) return fallback;
    return static_cast<std::uint32_t>(std::stoul(found->second));
}
std::uint64_t u64(const std::unordered_map<std::string,std::string>& values,
                  const std::string& key, std::uint64_t fallback) {
    const auto found=values.find(key);
    if (found==values.end()) return fallback;
    return std::stoull(found->second);
}
bool flag(const std::unordered_map<std::string,std::string>& values,
          const std::string& key) {
    const auto found=values.find(key);
    return found!=values.end() && found->second=="1";
}
class TemporaryPolicyFile {
public:
    explicit TemporaryPolicyFile(const std::filesystem::path& target) {
        static std::atomic<std::uint64_t> counter{0};
        std::random_device random;
        for (unsigned attempt=0; attempt<16; ++attempt) {
            const auto nonce=(static_cast<std::uint64_t>(random())<<32) ^
                static_cast<std::uint64_t>(random()) ^
                counter.fetch_add(1,std::memory_order_relaxed);
            path_=target;
            path_ += ".tmp-"+std::to_string(nonce);
#ifdef _WIN32
            file_=CreateFileW(path_.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,
                              FILE_ATTRIBUTE_TEMPORARY|FILE_FLAG_WRITE_THROUGH,nullptr);
            if (file_==INVALID_HANDLE_VALUE) {
                const auto error=GetLastError();
                if (error==ERROR_FILE_EXISTS || error==ERROR_ALREADY_EXISTS) continue;
                throw std::system_error(static_cast<int>(error),std::system_category(),
                                        "cannot create temporary policy state");
            }
            if (GetFileType(file_)!=FILE_TYPE_DISK) {
                CloseHandle(file_);
                file_=INVALID_HANDLE_VALUE;
                DeleteFileW(path_.c_str());
                throw std::runtime_error("temporary policy state is not a disk file");
            }
#else
            file_=::open(path_.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,
                         S_IRUSR|S_IWUSR);
            if (file_<0) {
                const auto error=errno;
                if (error==EEXIST) continue;
                throw std::system_error(error,std::generic_category(),
                                        "cannot create temporary policy state");
            }
            struct stat status{};
            if (::fstat(file_,&status)!=0) {
                const auto error=errno;
                ::close(file_);
                file_=-1;
                ::unlink(path_.c_str());
                throw std::system_error(error,std::generic_category(),
                                        "cannot verify temporary policy state");
            }
            if (!S_ISREG(status.st_mode)) {
                ::close(file_);
                file_=-1;
                ::unlink(path_.c_str());
                throw std::runtime_error("temporary policy state is not a regular file");
            }
#endif
            return;
        }
        throw std::runtime_error("could not create unique temporary policy state");
    }

    ~TemporaryPolicyFile() {
#ifdef _WIN32
        if (file_!=INVALID_HANDLE_VALUE) CloseHandle(file_);
        if (!committed_) DeleteFileW(path_.c_str());
#else
        if (file_>=0) ::close(file_);
        if (!committed_) ::unlink(path_.c_str());
#endif
    }

    TemporaryPolicyFile(const TemporaryPolicyFile&)=delete;
    TemporaryPolicyFile& operator=(const TemporaryPolicyFile&)=delete;

    void write(const std::string& contents) {
        std::size_t offset=0;
        while (offset<contents.size()) {
#ifdef _WIN32
            const auto amount=static_cast<DWORD>((std::min)(
                contents.size()-offset,
                static_cast<std::size_t>((std::numeric_limits<DWORD>::max)())));
            DWORD written=0;
            if (!WriteFile(file_,contents.data()+offset,amount,&written,nullptr))
                throw std::system_error(static_cast<int>(GetLastError()),
                    std::system_category(),"cannot write temporary policy state");
            if (!written)
                throw std::system_error(ERROR_WRITE_FAULT,std::system_category(),
                                        "cannot write temporary policy state");
            offset+=written;
#else
            const auto written=::write(file_,contents.data()+offset,contents.size()-offset);
            if (written<0 && errno==EINTR) continue;
            if (written<0)
                throw std::system_error(errno,std::generic_category(),
                                        "cannot write temporary policy state");
            if (!written) throw std::runtime_error("temporary policy write made no progress");
            offset+=static_cast<std::size_t>(written);
#endif
        }
#ifdef _WIN32
        if (!FlushFileBuffers(file_))
            throw std::system_error(static_cast<int>(GetLastError()),std::system_category(),
                                    "cannot flush temporary policy state");
#else
        if (::fsync(file_)!=0)
            throw std::system_error(errno,std::generic_category(),
                                    "cannot flush temporary policy state");
#endif
    }

    void replace(const std::filesystem::path& target) {
#ifdef _WIN32
        if (!CloseHandle(file_)) {
            const auto error=GetLastError();
            file_=INVALID_HANDLE_VALUE;
            throw std::system_error(static_cast<int>(error),std::system_category(),
                                    "cannot close temporary policy state");
        }
        file_=INVALID_HANDLE_VALUE;
        if (!MoveFileExW(path_.c_str(),target.c_str(),
                         MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH))
            throw std::system_error(static_cast<int>(GetLastError()),std::system_category(),
                                    "cannot commit policy state");
#else
        if (::close(file_)!=0) {
            const auto error=errno;
            file_=-1;
            throw std::system_error(error,std::generic_category(),
                                    "cannot close temporary policy state");
        }
        file_=-1;
        if (::rename(path_.c_str(),target.c_str())!=0)
            throw std::system_error(errno,std::generic_category(),
                                    "cannot commit policy state");
#endif
        committed_=true;
    }

private:
    std::filesystem::path path_;
#ifdef _WIN32
    HANDLE file_=INVALID_HANDLE_VALUE;
#else
    int file_=-1;
#endif
    bool committed_=false;
};

void writeAtomic(const std::filesystem::path& path, const PolicyState& state) {
    const auto parent=path.parent_path();
    if (!parent.empty()) std::filesystem::create_directories(parent);
    std::string contents;
    contents.reserve(256);
    contents += "version="+std::to_string(state.version)+"\n";
    contents += "epoch="+std::to_string(state.epoch)+"\n";
    contents += "browser_chrome="+std::to_string(state.browser_chrome ? 1 : 0)+"\n";
    contents += "browser_edge="+std::to_string(state.browser_edge ? 1 : 0)+"\n";
    contents += "browser_firefox="+std::to_string(state.browser_firefox ? 1 : 0)+"\n";
    contents += "browser_brave="+std::to_string(state.browser_brave ? 1 : 0)+"\n";
    contents += "browser_opera="+std::to_string(state.browser_opera ? 1 : 0)+"\n";
    contents += "disable_browser_doh="+std::to_string(state.disable_browser_doh ? 1 : 0)+"\n";
    contents += "https_interception="+std::to_string(state.https_interception ? 1 : 0)+"\n";
    writeFileAtomically(path,contents);
}
}

void writeFileAtomically(const std::filesystem::path& path, std::string_view contents) {
    const auto parent=path.parent_path();
    if (!parent.empty()) std::filesystem::create_directories(parent);
    TemporaryPolicyFile temporary(path);
    temporary.write(std::string(contents));
    temporary.replace(path);
}

PolicyRuntime::PolicyRuntime(std::filesystem::path state_path)
    : state_path_(std::move(state_path)),
      rollback_path_(state_path_.string()+".rollback"),
      state_{} {
    if (std::filesystem::exists(state_path_)) load();
}

PolicyState PolicyRuntime::state() const { return state_; }

bool PolicyRuntime::authorize(PolicyRole role, PolicyAction action) const {
    if (action==PolicyAction::read) return true;
    if (action==PolicyAction::apply) return role==PolicyRole::administrator ||
                                               role==PolicyRole::operator_role;
    return role==PolicyRole::administrator;
}

PolicyState PolicyRuntime::apply(const PolicyState& candidate, PolicyRole role) {
    if (!authorize(role,PolicyAction::apply))
        throw std::runtime_error("insufficient policy role");
    if (candidate.https_interception)
        throw std::runtime_error("HTTPS interception is not supported");
    if (candidate.disable_browser_doh &&
        !(candidate.browser_chrome || candidate.browser_edge ||
          candidate.browser_firefox || candidate.browser_brave ||
          candidate.browser_opera))
        throw std::runtime_error("browser DoH policy has no browser target");
    if (state_.version==(std::numeric_limits<std::uint32_t>::max)() ||
        state_.epoch==(std::numeric_limits<std::uint64_t>::max)())
        throw std::runtime_error("policy version counter exhausted");
    if (std::filesystem::exists(state_path_)) {
        std::error_code error;
        std::filesystem::copy_file(state_path_,rollback_path_,
                                   std::filesystem::copy_options::overwrite_existing,error);
        if (error) throw std::runtime_error("cannot create policy rollback state");
    }
    auto next=candidate;
    next.version=state_.version+1;
    next.epoch=state_.epoch+1;
    writeAtomic(state_path_,next);
    state_=next;
    return state_;
}

PolicyState PolicyRuntime::rollback(PolicyRole role) {
    if (!authorize(role,PolicyAction::rollback))
        throw std::runtime_error("insufficient policy role");
    if (!std::filesystem::exists(rollback_path_))
        throw std::runtime_error("no policy rollback state");
    if (state_.version==(std::numeric_limits<std::uint32_t>::max)() ||
        state_.epoch==(std::numeric_limits<std::uint64_t>::max)())
        throw std::runtime_error("policy version counter exhausted");
    const auto next_version=state_.version+1;
    const auto next_epoch=state_.epoch+1;
    const auto current=state_;
    std::filesystem::path old=state_path_;
    state_path_=rollback_path_;
    try { load(); }
    catch (...) { state_path_=old; state_=current; throw; }
    auto restored=state_;
    state_path_=old;
    state_=current;
    if (current.version==0 || current.epoch==0 ||
        restored.version!=current.version-1 ||
        restored.epoch!=current.epoch-1)
        throw std::runtime_error("policy rollback state is stale or inconsistent");
    restored.version=next_version;
    restored.epoch=next_epoch;
    writeAtomic(state_path_,restored);
    state_=restored;
    std::error_code remove_error;
    std::filesystem::remove(rollback_path_,remove_error);
    if (remove_error)
        throw std::system_error(remove_error,
            "rollback committed but could not remove stale policy rollback state");
    return state_;
}

void PolicyRuntime::persist(const PolicyState& policy) {
    if (policy.https_interception)
        throw std::runtime_error("HTTPS interception is not supported");
    writeAtomic(state_path_,policy);
    state_=policy;
}

void PolicyRuntime::load() {
    std::ifstream input(state_path_);
    if (!input) throw std::runtime_error("cannot open policy state");
    std::unordered_map<std::string,std::string> values;
    std::string line;
    while (std::getline(input,line)) {
        const auto equals=line.find('=');
        if (equals==std::string::npos) continue;
        values[line.substr(0,equals)]=line.substr(equals+1);
    }
    state_.version=u32(values,"version",1);
    state_.epoch=u64(values,"epoch",0);
    state_.browser_chrome=flag(values,"browser_chrome");
    state_.browser_edge=flag(values,"browser_edge");
    state_.browser_firefox=flag(values,"browser_firefox");
    state_.browser_brave=flag(values,"browser_brave");
    state_.browser_opera=flag(values,"browser_opera");
    state_.disable_browser_doh=flag(values,"disable_browser_doh");
    state_.https_interception=flag(values,"https_interception");
    if (state_.https_interception)
        throw std::runtime_error("persisted policy requests unsupported HTTPS interception");
}

std::vector<std::uint8_t> sha256File(const std::filesystem::path& path) {
#ifdef _WIN32
    BCRYPT_ALG_HANDLE algorithm=nullptr;
    if (BCryptOpenAlgorithmProvider(&algorithm,BCRYPT_SHA256_ALGORITHM,nullptr,0)!=0)
        throw std::runtime_error("SHA-256 provider unavailable");
    HANDLE file=CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
    if (file==INVALID_HANDLE_VALUE) {
        BCryptCloseAlgorithmProvider(algorithm,0);
        throw std::runtime_error("cannot open file for SHA-256");
    }
    std::vector<std::uint8_t> digest(32);
    std::array<std::uint8_t,8192> buffer{};
    DWORD hash_object_size=0,unused=0,read=0;
    if (BCryptGetProperty(algorithm,BCRYPT_OBJECT_LENGTH,
                          reinterpret_cast<PUCHAR>(&hash_object_size),sizeof(hash_object_size),&unused,0)!=0) {
        CloseHandle(file); BCryptCloseAlgorithmProvider(algorithm,0);
        throw std::runtime_error("cannot initialize SHA-256");
    }
    std::vector<std::uint8_t> hash_object(hash_object_size);
    BCRYPT_HASH_HANDLE hash=nullptr;
    if (BCryptCreateHash(algorithm,&hash,hash_object.data(),hash_object_size,nullptr,0,0)!=0) {
        CloseHandle(file); BCryptCloseAlgorithmProvider(algorithm,0);
        throw std::runtime_error("cannot initialize SHA-256");
    }
    for (;;) {
        if (!ReadFile(file,buffer.data(),static_cast<DWORD>(buffer.size()),&read,nullptr)) {
            BCryptDestroyHash(hash); CloseHandle(file); BCryptCloseAlgorithmProvider(algorithm,0);
            throw std::runtime_error("cannot read file for SHA-256");
        }
        if (!read) break;
        if (BCryptHashData(hash,buffer.data(),read,0)!=0) {
            BCryptDestroyHash(hash); CloseHandle(file); BCryptCloseAlgorithmProvider(algorithm,0);
            throw std::runtime_error("SHA-256 failed");
        }
    }
    const bool success=BCryptFinishHash(hash,digest.data(),static_cast<ULONG>(digest.size()),0)==0;
    BCryptDestroyHash(hash); CloseHandle(file); BCryptCloseAlgorithmProvider(algorithm,0);
    if (!success) throw std::runtime_error("SHA-256 failed");
    return digest;
#else
    std::ifstream input(path,std::ios::binary);
    if (!input) throw std::runtime_error("cannot open file for SHA-256");
    throw std::runtime_error("SHA-256 provider unavailable on this platform");
#endif
}

std::string sha256Hex(const std::vector<std::uint8_t>& digest) {
    static constexpr char hex[]="0123456789abcdef";
    std::string result;
    result.reserve(digest.size()*2);
    for (auto byte:digest) {
        result.push_back(hex[byte>>4]);
        result.push_back(hex[byte&0xf]);
    }
    return result;
}
}
