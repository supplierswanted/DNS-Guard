#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include "dnsguard/DNSProxy.hpp"
#include "dnsguard/DNSProbe.hpp"
#include "dnsguard/PolicyListManager.hpp"
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace {
using namespace std::chrono_literals;

#ifdef _WIN32
using NativeSocket = SOCKET;
constexpr NativeSocket invalid_socket = INVALID_SOCKET;
using SocketLength = int;
void closeSocket(NativeSocket socket) { if (socket != invalid_socket) closesocket(socket); }
int lastSocketError() { return WSAGetLastError(); }
bool timeoutError(int error) { return error == WSAETIMEDOUT || error == WSAECONNRESET; }
#else
using NativeSocket = int;
constexpr NativeSocket invalid_socket = -1;
using SocketLength = socklen_t;
void closeSocket(NativeSocket socket) { if (socket != invalid_socket) close(socket); }
int lastSocketError() { return errno; }
bool timeoutError(int error) { return error == EAGAIN || error == EWOULDBLOCK || error == EINTR; }
#endif

class Socket {
public:
    explicit Socket(NativeSocket value = invalid_socket) : value_(value) {}
    ~Socket() { closeSocket(value_); }
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
    Socket(Socket&& other) noexcept : value_(std::exchange(other.value_,invalid_socket)) {}
    Socket& operator=(Socket&& other) noexcept {
        if (this != &other) {
            closeSocket(value_);
            value_ = std::exchange(other.value_,invalid_socket);
        }
        return *this;
    }
    [[nodiscard]] NativeSocket get() const { return value_; }
    [[nodiscard]] explicit operator bool() const { return value_ != invalid_socket; }
private:
    NativeSocket value_;
};

void check(bool condition, std::string_view message) {
    if (!condition) throw std::runtime_error(std::string(message));
}

void setReceiveTimeout(NativeSocket socket, unsigned milliseconds) {
#ifdef _WIN32
    const DWORD value = milliseconds;
    check(setsockopt(socket,SOL_SOCKET,SO_RCVTIMEO,
                     reinterpret_cast<const char*>(&value),sizeof(value)) == 0,
          "could not set socket receive timeout");
#else
    const timeval value{static_cast<time_t>(milliseconds / 1000),
                        static_cast<suseconds_t>((milliseconds % 1000) * 1000)};
    check(setsockopt(socket,SOL_SOCKET,SO_RCVTIMEO,&value,sizeof(value)) == 0,
          "could not set socket receive timeout");
#endif
}

sockaddr_in loopback(unsigned short port = 0) {
    sockaddr_in endpoint{};
    endpoint.sin_family = AF_INET;
    endpoint.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    endpoint.sin_port = htons(port);
    return endpoint;
}

unsigned short boundPort(NativeSocket socket) {
    sockaddr_in endpoint{};
    SocketLength length = sizeof(endpoint);
    check(getsockname(socket,reinterpret_cast<sockaddr*>(&endpoint),&length) == 0,
          "getsockname failed");
    return ntohs(endpoint.sin_port);
}

unsigned short availableTcpPort() {
    Socket socket(::socket(AF_INET,SOCK_STREAM,IPPROTO_TCP));
    check(static_cast<bool>(socket),"could not create port reservation socket");
    auto endpoint = loopback();
    check(bind(socket.get(),reinterpret_cast<sockaddr*>(&endpoint),sizeof(endpoint)) == 0,
          "could not reserve a loopback port");
    return boundPort(socket.get());
}

std::vector<std::uint8_t> query(std::string_view domain, std::uint16_t id = 0x1234) {
    std::vector<std::uint8_t> packet{
        static_cast<std::uint8_t>(id >> 8),static_cast<std::uint8_t>(id),
        1,0,0,1,0,0,0,0,0,0
    };
    std::size_t offset = 0;
    while (offset < domain.size()) {
        const auto end = domain.find('.',offset);
        const auto count = end == domain.npos ? domain.size()-offset : end-offset;
        check(count > 0 && count <= 63,"invalid test domain label");
        packet.push_back(static_cast<std::uint8_t>(count));
        for (std::size_t i=0;i<count;++i)
            packet.push_back(static_cast<std::uint8_t>(domain[offset+i]));
        if (end == domain.npos) break;
        offset = end+1;
    }
    packet.insert(packet.end(),{0,0,1,0,1});
    return packet;
}

std::string questionName(const std::vector<std::uint8_t>& packet) {
    check(packet.size() >= 17,"short DNS question");
    std::string result;
    std::size_t offset = 12;
    while (offset < packet.size()) {
        const auto length = packet[offset++];
        if (!length) return result;
        check((length & 0xc0u) == 0 && length <= packet.size()-offset,
              "invalid DNS question name");
        if (!result.empty()) result.push_back('.');
        for (std::size_t i=0;i<length;++i) {
            auto c = static_cast<char>(packet[offset+i]);
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c+('a'-'A'));
            result.push_back(c);
        }
        offset += length;
    }
    throw std::runtime_error("unterminated DNS question");
}

std::vector<std::uint8_t> response(const std::vector<std::uint8_t>& packet) {
    auto result = packet;
    result[2] = 0x81;
    result[3] = 0x80;
    return result;
}

class FakeUpstream {
public:
    FakeUpstream()
        : socket_(::socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP)) {
        check(static_cast<bool>(socket_),"could not create fake-upstream UDP socket");
        auto endpoint = loopback();
        check(bind(socket_.get(),reinterpret_cast<sockaddr*>(&endpoint),sizeof(endpoint)) == 0,
              "could not bind fake-upstream UDP socket");
        setReceiveTimeout(socket_.get(),50);
        port_ = boundPort(socket_.get());
        worker_ = std::jthread([this](std::stop_token stop) { run(stop); });
    }

    ~FakeUpstream() {
        worker_.request_stop();
        if (worker_.joinable()) worker_.join();
        for (auto& delayed : delayed_) delayed.request_stop();
        for (auto& delayed : delayed_)
            if (delayed.joinable()) delayed.join();
    }

    [[nodiscard]] unsigned short port() const { return port_; }
    [[nodiscard]] std::size_t requests() const {
        std::lock_guard lock(mutex_);
        return requests_;
    }

    void rethrowWorkerError() const {
        std::lock_guard lock(mutex_);
        if (error_) std::rethrow_exception(error_);
    }

private:
    void send(const std::vector<std::uint8_t>& packet,
              const sockaddr_in& peer, SocketLength peer_length) {
        const auto count = ::sendto(socket_.get(),
            reinterpret_cast<const char*>(packet.data()),static_cast<int>(packet.size()),0,
            reinterpret_cast<const sockaddr*>(&peer),peer_length);
        check(count == static_cast<int>(packet.size()),"fake upstream send failed");
    }

    void run(std::stop_token stop) {
        try {
            std::array<std::uint8_t,65536> buffer{};
            while (!stop.stop_requested()) {
                sockaddr_in peer{};
                SocketLength peer_length = sizeof(peer);
                const auto count = ::recvfrom(socket_.get(),reinterpret_cast<char*>(buffer.data()),
                    static_cast<int>(buffer.size()),0,reinterpret_cast<sockaddr*>(&peer),&peer_length);
                if (count < 0) {
                    if (stop.stop_requested() || timeoutError(lastSocketError())) continue;
                    throw std::runtime_error("fake upstream receive failed");
                }
                std::vector<std::uint8_t> packet(buffer.begin(),buffer.begin()+count);
                const auto name = questionName(packet);
                {
                    std::lock_guard lock(mutex_);
                    ++requests_;
                }
                if (name == "timeout.example") {
                    delayed_.emplace_back([this,packet=std::move(packet),peer,peer_length]
                        (std::stop_token delayed_stop) {
                            std::this_thread::sleep_for(600ms);
                            if (delayed_stop.stop_requested()) return;
                            try { send(response(packet),peer,peer_length); }
                            catch (...) {
                                std::lock_guard lock(mutex_);
                                error_ = std::current_exception();
                            }
                        });
                    continue;
                }
                if (name == "wrongid.example") {
                    auto invalid = response(packet);
                    invalid[0] ^= 0x80;
                    send(invalid,peer,peer_length);
                } else if (name == "wrongquestion.example") {
                    auto invalid = response(packet);
                    if (invalid.size() > 13) invalid[13] ^= 1;
                    send(invalid,peer,peer_length);
                }
                send(response(packet),peer,peer_length);
            }
        } catch (...) {
            std::lock_guard lock(mutex_);
            error_ = std::current_exception();
        }
    }

    Socket socket_;
    unsigned short port_ = 0;
    mutable std::mutex mutex_;
    std::size_t requests_ = 0;
    std::exception_ptr error_;
    std::jthread worker_;
    std::vector<std::jthread> delayed_;
};

enum class FakeTcpReply {
    valid,
    missing_question,
    short_frame,
    truncated_body,
    mismatched_id,
    mismatched_question,
    mismatched_id_then_late_valid
};

class FakeTcpUpstream {
public:
    explicit FakeTcpUpstream(FakeTcpReply reply)
        : socket_(::socket(AF_INET,SOCK_STREAM,IPPROTO_TCP)), reply_(reply) {
        check(static_cast<bool>(socket_),"could not create fake-upstream TCP socket");
        auto endpoint = loopback();
        check(bind(socket_.get(),reinterpret_cast<sockaddr*>(&endpoint),sizeof(endpoint)) == 0,
              "could not bind fake-upstream TCP socket");
        check(listen(socket_.get(),4) == 0,"could not listen on fake-upstream TCP socket");
        port_ = boundPort(socket_.get());
        worker_ = std::jthread([this](std::stop_token stop) { run(stop); });
    }

    ~FakeTcpUpstream() {
        if (worker_.joinable()) {
            worker_.request_stop();
            Socket wake(::socket(AF_INET,SOCK_STREAM,IPPROTO_TCP));
            if (wake) {
                auto endpoint = loopback(port_);
                ::connect(wake.get(),reinterpret_cast<sockaddr*>(&endpoint),sizeof(endpoint));
            }
            worker_.join();
        }
    }

    [[nodiscard]] unsigned short port() const { return port_; }

    [[nodiscard]] std::size_t requests() const {
        std::lock_guard lock(mutex_);
        return requests_;
    }

    void rethrowWorkerError() const {
        std::lock_guard lock(mutex_);
        if (error_) std::rethrow_exception(error_);
    }

private:
    static bool receive(NativeSocket socket, std::uint8_t* data, std::size_t size) {
        while (size) {
            const auto count = ::recv(socket,reinterpret_cast<char*>(data),
                                      static_cast<int>(size),0);
            if (count <= 0) return false;
            data += count;
            size -= static_cast<std::size_t>(count);
        }
        return true;
    }

    static bool send(NativeSocket socket, const std::uint8_t* data, std::size_t size) {
        while (size) {
            const auto count = ::send(socket,reinterpret_cast<const char*>(data),
                                      static_cast<int>(size),0);
            if (count <= 0) return false;
            data += count;
            size -= static_cast<std::size_t>(count);
        }
        return true;
    }

    static bool receiveQuery(NativeSocket socket, std::vector<std::uint8_t>& packet) {
        std::array<std::uint8_t,2> prefix{};
        if (!receive(socket,prefix.data(),prefix.size())) return false;
        const auto size = (static_cast<std::size_t>(prefix[0]) << 8) | prefix[1];
        if (size < 12) return false;
        packet.resize(size);
        return receive(socket,packet.data(),packet.size());
    }

    static bool sendReply(NativeSocket socket, const std::vector<std::uint8_t>& answer,
                          std::size_t declared_size = 0) {
        if (!declared_size) declared_size=answer.size();
        const std::array<std::uint8_t,2> prefix{
            static_cast<std::uint8_t>(declared_size >> 8),
            static_cast<std::uint8_t>(declared_size)};
        return send(socket,prefix.data(),prefix.size()) &&
            send(socket,answer.data(),answer.size());
    }

    void countRequest() {
        std::lock_guard lock(mutex_);
        ++requests_;
    }

    void run(std::stop_token stop) {
        try {
            sockaddr_in peer{};
            SocketLength peer_length = sizeof(peer);
            Socket connection(::accept(socket_.get(),reinterpret_cast<sockaddr*>(&peer),&peer_length));
            if (!connection || stop.stop_requested()) return;
            std::vector<std::uint8_t> packet;
            check(receiveQuery(connection.get(),packet),
                  "fake TCP upstream could not read query");
            countRequest();
            if (reply_==FakeTcpReply::mismatched_id_then_late_valid) {
                auto mismatched=response(packet);
                mismatched[1]^=1;
                check(sendReply(connection.get(),mismatched),
                      "fake TCP upstream could not write mismatched response");
                const auto late=response(packet);
                check(sendReply(connection.get(),late),
                      "fake TCP upstream could not write late response");

                std::vector<std::uint8_t> next_packet;
                if (!receiveQuery(connection.get(),next_packet)) {
                    connection=Socket{};
                    peer={};
                    peer_length=sizeof(peer);
                    connection=Socket(::accept(socket_.get(),
                        reinterpret_cast<sockaddr*>(&peer),&peer_length));
                    if (!connection || stop.stop_requested()) return;
                    check(receiveQuery(connection.get(),next_packet),
                          "fake TCP upstream could not read retried query");
                }
                countRequest();
                check(sendReply(connection.get(),response(next_packet)),
                      "fake TCP upstream could not write recovered response");
                return;
            }

            std::vector<std::uint8_t> answer;
            if (reply_==FakeTcpReply::missing_question ||
                reply_==FakeTcpReply::short_frame) {
                answer.assign(reply_==FakeTcpReply::short_frame ? 11 : 12,0);
                answer[0]=packet[0];
                answer[1]=packet[1];
                answer[2]=0x81;
                answer[3]=0x80;
                if (reply_==FakeTcpReply::missing_question) answer[5]=1;
            } else {
                answer=response(packet);
                if (reply_==FakeTcpReply::mismatched_id) answer[1]^=1;
                if (reply_==FakeTcpReply::mismatched_question) answer[13]^=1;
            }
            const auto declared_size=reply_==FakeTcpReply::truncated_body
                ? answer.size()+1 : answer.size();
            check(sendReply(connection.get(),answer,declared_size),
                  "fake TCP upstream could not write response");
        } catch (...) {
            std::lock_guard lock(mutex_);
            error_ = std::current_exception();
        }
    }

    Socket socket_;
    FakeTcpReply reply_;
    unsigned short port_ = 0;
    mutable std::mutex mutex_;
    std::exception_ptr error_;
    std::size_t requests_ = 0;
    std::jthread worker_;
};

class TemporaryDirectory {
public:
    TemporaryDirectory() {
        for (unsigned attempt=0;attempt<100;++attempt) {
            path_ = std::filesystem::temp_directory_path() /
                ("dns-guard-proxy-test-" + std::to_string(
                    std::chrono::steady_clock::now().time_since_epoch().count()) +
                 "-" + std::to_string(attempt));
            std::error_code error;
            if (std::filesystem::create_directory(path_,error)) return;
            if (error && error != std::errc::file_exists)
                throw std::filesystem::filesystem_error("create test directory",path_,error);
        }
        throw std::runtime_error("could not create unique test directory");
    }
    ~TemporaryDirectory() {
        std::error_code error;
        std::filesystem::remove_all(path_,error);
    }
    [[nodiscard]] const std::filesystem::path& path() const { return path_; }
private:
    std::filesystem::path path_;
};

class RunningProxy {
public:
    explicit RunningProxy(const std::filesystem::path& config)
        : proxy_(dnsguard::loadProxyConfig(config)),
          worker_([this](std::stop_token stop) {
              try { proxy_.run(stop); }
              catch (...) {
                  std::lock_guard lock(mutex_);
                  error_ = std::current_exception();
              }
          }) {}

    ~RunningProxy() { stop(); }

    void waitReady(unsigned short port) {
        const auto deadline = std::chrono::steady_clock::now()+3s;
        while (std::chrono::steady_clock::now() < deadline) {
            rethrowWorkerError();
            Socket socket(::socket(AF_INET,SOCK_STREAM,IPPROTO_TCP));
            if (socket) {
                auto endpoint = loopback(port);
                if (connect(socket.get(),reinterpret_cast<sockaddr*>(&endpoint),sizeof(endpoint)) == 0)
                    return;
            }
            std::this_thread::sleep_for(20ms);
        }
        throw std::runtime_error("DNS proxy did not open its loopback listener");
    }

    void stop() {
        if (worker_.joinable()) {
            worker_.request_stop();
            worker_.join();
        }
        rethrowWorkerError();
    }

private:
    void rethrowWorkerError() {
        std::lock_guard lock(mutex_);
        if (error_) std::rethrow_exception(error_);
    }

    dnsguard::DNSProxy proxy_;
    std::mutex mutex_;
    std::exception_ptr error_;
    std::jthread worker_;
};

std::vector<std::uint8_t> exchange(NativeSocket client, unsigned short port,
                                   const std::vector<std::uint8_t>& packet) {
    auto destination = loopback(port);
    const auto sent = ::sendto(client,reinterpret_cast<const char*>(packet.data()),
        static_cast<int>(packet.size()),0,reinterpret_cast<sockaddr*>(&destination),
        sizeof(destination));
    check(sent == static_cast<int>(packet.size()),"client DNS send failed");
    std::array<std::uint8_t,65536> answer{};
    sockaddr_in peer{};
    SocketLength peer_length = sizeof(peer);
    const auto received = ::recvfrom(client,reinterpret_cast<char*>(answer.data()),
        static_cast<int>(answer.size()),0,reinterpret_cast<sockaddr*>(&peer),&peer_length);
    check(received >= 12,"client DNS receive failed or returned a short response");
    return {answer.begin(),answer.begin()+received};
}

std::vector<std::uint8_t> exchangeTcp(unsigned short port,
                                      const std::vector<std::uint8_t>& packet) {
    Socket client(::socket(AF_INET,SOCK_STREAM,IPPROTO_TCP));
    check(static_cast<bool>(client),"could not create TCP DNS client socket");
    setReceiveTimeout(client.get(),3000);
    auto endpoint = loopback(port);
    check(connect(client.get(),reinterpret_cast<sockaddr*>(&endpoint),sizeof(endpoint)) == 0,
          "could not connect TCP DNS client");
    const auto transfer = [&](std::uint8_t* data, std::size_t size, bool writing) {
        while (size) {
            const auto count = writing
                ? ::send(client.get(),reinterpret_cast<const char*>(data),static_cast<int>(size),0)
                : ::recv(client.get(),reinterpret_cast<char*>(data),static_cast<int>(size),0);
            if (count <= 0) return false;
            data += count;
            size -= static_cast<std::size_t>(count);
        }
        return true;
    };
    std::array<std::uint8_t,2> prefix{
        static_cast<std::uint8_t>(packet.size() >> 8),
        static_cast<std::uint8_t>(packet.size())};
    check(transfer(prefix.data(),prefix.size(),true),"could not write TCP DNS query length");
    auto request = packet;
    check(transfer(request.data(),request.size(),true),
          "could not write TCP DNS query");
    check(transfer(prefix.data(),prefix.size(),false),"could not read TCP DNS response length");
    const auto size = (static_cast<std::size_t>(prefix[0]) << 8) | prefix[1];
    std::vector<std::uint8_t> answer(size);
    check(transfer(answer.data(),answer.size(),false),"could not read TCP DNS response");
    return answer;
}

void checkResponse(const std::vector<std::uint8_t>& answer,
                   const std::vector<std::uint8_t>& request,
                   unsigned rcode, std::string_view label) {
    check(answer.size() >= request.size(),"DNS response omitted the original question");
    check(answer[0] == request[0] && answer[1] == request[1],
          "DNS response transaction ID mismatch");
    check((answer[2] & 0x80) != 0,"DNS response lacks QR");
    check(static_cast<unsigned>(answer[3] & 0x0f) == rcode,label);
    check(std::equal(request.begin()+12,request.end(),answer.begin()+12),
          "DNS response question mismatch");
}

void run() {
#ifdef _WIN32
    WSADATA data{};
    check(WSAStartup(MAKEWORD(2,2),&data) == 0,"Winsock startup failed");
    struct WinsockCleanup { ~WinsockCleanup() { WSACleanup(); } } winsock_cleanup;
#endif
    TemporaryDirectory directory;
    FakeUpstream upstream;
    const auto policy_directory = directory.path()/"ui";
    std::filesystem::create_directory(policy_directory);
    const auto blocklist = policy_directory/"blocked.txt";
    const auto allowlist = policy_directory/"allowed.txt";
    const auto config = directory.path()/"proxy.conf";
    {
        std::ofstream out(blocklist);
        out << "blocked.example\nconflict.example\n";
        check(out.good(),"could not write blocklist test fixture");
    }
    {
        std::ofstream out(allowlist);
        out << "conflict.example\n";
        check(out.good(),"could not write allowlist test fixture");
    }
    const auto listen_port = availableTcpPort();
    {
        std::ofstream out(config);
        out << "listen_ipv4=127.0.0.1\n"
            << "listen_port=" << listen_port << '\n'
            << "upstream_ipv4=127.0.0.1\n"
            << "upstream_port=" << upstream.port() << '\n'
            << "timeout_ms=150\nworkers=4\nqueue_capacity=16\n"
            << "blocklist=ui/blocked.txt\nallowlist=ui/allowed.txt\n";
        check(out.good(),"could not write proxy test configuration");
    }
    Socket client(::socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP));
    check(static_cast<bool>(client),"could not create DNS client socket");
    setReceiveTimeout(client.get(),2500);
    auto endpoint = loopback();
    check(bind(client.get(),reinterpret_cast<sockaddr*>(&endpoint),sizeof(endpoint)) == 0,
          "could not bind DNS client socket");

    RunningProxy proxy(config);
    proxy.waitReady(listen_port);

    const auto waitForCode = [&](const std::string& domain, unsigned rcode,
                                 std::string_view failure) {
        const auto deadline=std::chrono::steady_clock::now()+3s;
        while (std::chrono::steady_clock::now()<deadline) {
            const auto request=query(domain);
            const auto answer=exchange(client.get(),listen_port,request);
            if (answer.size()>=4 && (answer[2]&0x80) &&
                static_cast<unsigned>(answer[3]&0x0f)==rcode) {
                checkResponse(answer,request,rcode,failure);
                return;
            }
            std::this_thread::sleep_for(40ms);
        }
        throw std::runtime_error(std::string(failure));
    };

    const auto upstream_before_block = upstream.requests();
    auto packet = query("blocked.example");
    checkResponse(exchange(client.get(),listen_port,packet),packet,5,"blocked name was not refused");
    check(upstream.requests() == upstream_before_block,
          "blocked name reached the upstream");

    dnsguard::applyDomainRule(config,"ui-managed.example",
                              dnsguard::DomainRuleChange::block);
    waitForCode("ui-managed.example",5,
                "live UI-managed block rule was not reloaded by the DNS listener");
    const auto upstream_before_ui_rule=upstream.requests();
    packet=query("ui-managed.example");
    checkResponse(exchange(client.get(),listen_port,packet),packet,5,
                  "UI-managed policy was not enforced by the DNS listener");
    check(upstream.requests() == upstream_before_ui_rule,
          "UI-managed blocked name reached the upstream");
    const auto blocked_probe=dnsguard::queryConfiguredListener(
        dnsguard::loadProxyConfig(config),"ui-managed.example");
    check(blocked_probe.response_code==5 && blocked_probe.answer_count==0 &&
          !blocked_probe.truncated,
          "DNS query probe did not confirm the UI-managed block response");

    packet = query("conflict.example");
    checkResponse(exchange(client.get(),listen_port,packet),packet,0,
                  "allowlist did not take precedence");

    packet = query("wrongid.example");
    checkResponse(exchange(client.get(),listen_port,packet),packet,0,
                  "mismatched transaction ID prevented a later valid reply");

    packet = query("wrongquestion.example");
    checkResponse(exchange(client.get(),listen_port,packet),packet,0,
                  "mismatched question prevented a later valid reply");

    packet = query("timeout.example",0x4567);
    const auto started = std::chrono::steady_clock::now();
    checkResponse(exchange(client.get(),listen_port,packet),packet,2,
                  "upstream timeout did not produce SERVFAIL");
    check(std::chrono::steady_clock::now()-started < 2s,
          "upstream timeout exceeded the client deadline");

    packet = query("recovery.example",0x4567);
    checkResponse(exchange(client.get(),listen_port,packet),packet,0,
                  "late upstream response poisoned the next transaction");

    dnsguard::applyDomainRule(config,"ui-managed.example",
                              dnsguard::DomainRuleChange::allow);
    const auto upstream_before_unblocked_query=upstream.requests();
    waitForCode("ui-managed.example",0,
                "live UI-managed allow rule was not reloaded by the DNS listener");
    check(upstream.requests()>upstream_before_unblocked_query,
          "UI-managed unblocked name did not reach the upstream");
    const auto allowed_probe=dnsguard::queryConfiguredListener(
        dnsguard::loadProxyConfig(config),"ui-managed.example");
    check(allowed_probe.response_code==0 && !allowed_probe.truncated,
          "DNS query probe did not confirm the UI-managed allow response");
    proxy.stop();
    upstream.rethrowWorkerError();

    const std::array<FakeTcpReply,5> malformed_replies{
        FakeTcpReply::missing_question,
        FakeTcpReply::short_frame,
        FakeTcpReply::truncated_body,
        FakeTcpReply::mismatched_id,
        FakeTcpReply::mismatched_question
    };
    for (std::size_t index=0; index<malformed_replies.size(); ++index) {
        FakeTcpUpstream malformed_primary(malformed_replies[index]);
        FakeTcpUpstream valid_secondary(FakeTcpReply::valid);
        const auto tcp_config = directory.path()/("tcp-proxy-"+std::to_string(index)+".conf");
        const auto tcp_listen_port = availableTcpPort();
        {
            std::ofstream out(tcp_config);
            out << "listen_ipv4=127.0.0.1\n"
                << "listen_port=" << tcp_listen_port << '\n'
                << "upstream_ipv4=127.0.0.1\n"
                << "upstream_port=" << malformed_primary.port() << '\n'
                << "secondary_upstream_ipv4=127.0.0.1\n"
                << "secondary_upstream_port=" << valid_secondary.port() << '\n'
                << "timeout_ms=250\nworkers=2\nqueue_capacity=8\n";
            check(out.good(),"could not write TCP proxy test configuration");
        }
        RunningProxy tcp_proxy(tcp_config);
        tcp_proxy.waitReady(tcp_listen_port);
        packet = query("malformed-tcp-upstream-"+std::to_string(index)+".example");
        const auto tcp_answer = exchangeTcp(tcp_listen_port,packet);
        malformed_primary.rethrowWorkerError();
        valid_secondary.rethrowWorkerError();
        checkResponse(tcp_answer,packet,0,
                      "malformed TCP reply prevented upstream failover");
        check(malformed_primary.requests()==1 && valid_secondary.requests()==1,
              "malformed TCP reply did not use each upstream exactly once");
        tcp_proxy.stop();
    }

    FakeTcpUpstream sequence_primary(FakeTcpReply::mismatched_id_then_late_valid);
    FakeTcpUpstream sequence_secondary(FakeTcpReply::valid);
    const auto sequence_config=directory.path()/"tcp-sequence-proxy.conf";
    const auto sequence_listen_port=availableTcpPort();
    {
        std::ofstream out(sequence_config);
        out << "listen_ipv4=127.0.0.1\n"
            << "listen_port=" << sequence_listen_port << '\n'
            << "upstream_ipv4=127.0.0.1\n"
            << "upstream_port=" << sequence_primary.port() << '\n'
            << "secondary_upstream_ipv4=127.0.0.1\n"
            << "secondary_upstream_port=" << sequence_secondary.port() << '\n'
            << "timeout_ms=1000\nworkers=2\nqueue_capacity=8\n";
        check(out.good(),"could not write TCP sequence test configuration");
    }
    RunningProxy sequence_proxy(sequence_config);
    sequence_proxy.waitReady(sequence_listen_port);
    packet=query("first-stale.example",0x1201);
    checkResponse(exchangeTcp(sequence_listen_port,packet),packet,0,
                  "mismatched TCP response did not fail over");
    packet=query("second-fresh.example",0x1202);
    checkResponse(exchangeTcp(sequence_listen_port,packet),packet,0,
                  "fresh TCP response after mismatch failed");
    sequence_primary.rethrowWorkerError();
    sequence_secondary.rethrowWorkerError();
    check(sequence_primary.requests()==2 && sequence_secondary.requests()==1,
          "mismatched TCP response left a stale persistent connection reusable");
    sequence_proxy.stop();
}
}

int main() {
    try {
        run();
        std::cout << "Portable proxy loopback correlation, timeout, policy, and recovery tests passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Proxy loopback integration failure: " << error.what() << '\n';
        return 1;
    }
}
