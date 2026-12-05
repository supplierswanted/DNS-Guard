#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <mutex>
#include <span>
#include <stdexcept>
#include <string_view>
#include <thread>
#include <vector>

namespace {
using Clock = std::chrono::steady_clock;
#ifdef _WIN32
using Socket = SOCKET;
constexpr Socket invalid_socket = INVALID_SOCKET;
void closeSocket(Socket s) { closesocket(s); }
#else
using Socket = int;
constexpr Socket invalid_socket = -1;
void closeSocket(Socket s) { ::close(s); }
#endif

bool readExact(Socket socket, std::uint8_t* data, int size) {
    int offset = 0;
    while (offset < size) {
        const auto count = ::recv(socket,reinterpret_cast<char*>(data+offset),size-offset,0);
        if (count <= 0) return false;
        offset += count;
    }
    return true;
}

std::uint32_t number(std::string_view text, std::uint32_t max) {
    std::uint32_t value = 0;
    for (const char c : text) {
        if (c < '0' || c > '9') throw std::runtime_error("invalid numeric argument");
        value = value * 10u + static_cast<std::uint32_t>(c - '0');
        if (!value || value > max) throw std::runtime_error("numeric argument out of range");
    }
    return value;
}

std::vector<std::uint8_t> query(std::string_view name, std::uint16_t id) {
    std::vector<std::uint8_t> packet{static_cast<std::uint8_t>(id >> 8),
        static_cast<std::uint8_t>(id),1,0,0,1,0,0,0,0,0,0};
    while (!name.empty()) {
        const auto dot = name.find('.');
        const auto size = dot == name.npos ? name.size() : dot;
        if (!size || size > 63) throw std::runtime_error("invalid DNS label");
        packet.push_back(static_cast<std::uint8_t>(size));
        packet.insert(packet.end(),name.begin(),name.begin()+static_cast<std::ptrdiff_t>(size));
        name = dot == name.npos ? std::string_view{} : name.substr(dot+1);
    }
    packet.insert(packet.end(),{0,0,1,0,1});
    return packet;
}

struct Result { std::atomic<std::uint64_t> sent{0}, received{0}, failed{0}; std::mutex mutex; std::vector<double> latency; };

void worker(std::uint16_t port, std::string_view name, std::chrono::steady_clock::time_point end,
            Result& result, unsigned seed, bool tcp) {
    Socket client = invalid_socket;
    sockaddr_in endpoint{};
    endpoint.sin_family = AF_INET;
    endpoint.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    endpoint.sin_port = htons(port);
    const auto connectClient = [&]() {
        client = ::socket(AF_INET,tcp ? SOCK_STREAM : SOCK_DGRAM,
                          tcp ? IPPROTO_TCP : IPPROTO_UDP);
        if (client == invalid_socket) return false;
#ifdef _WIN32
        DWORD timeout = 200;
        setsockopt(client,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<char*>(&timeout),sizeof(timeout));
#else
        timeval timeout{0,200000};
        setsockopt(client,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
#endif
        if (::connect(client,reinterpret_cast<const sockaddr*>(&endpoint),sizeof(endpoint)) != 0) {
            closeSocket(client); client = invalid_socket; return false;
        }
        return true;
    };
    if (!connectClient()) { result.failed.fetch_add(1); return; }
    std::vector<std::uint8_t> answer(4096);
    std::uint16_t id = static_cast<std::uint16_t>(0x1000u + seed);
    while (Clock::now() < end) {
        if (client == invalid_socket) {
            if (!connectClient()) {
                result.failed.fetch_add(1);
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
                continue;
            }
        }
        id = static_cast<std::uint16_t>(id + 1u);
        const auto packet = query(name,id);
        const auto start = Clock::now();
        bool sent_ok = false;
        if (!tcp) {
            sent_ok = ::send(client,reinterpret_cast<const char*>(packet.data()),
                             static_cast<int>(packet.size()),0) == static_cast<int>(packet.size());
        } else {
            const std::uint8_t prefix[2]{static_cast<std::uint8_t>(packet.size() >> 8),
                                         static_cast<std::uint8_t>(packet.size())};
            sent_ok = ::send(client,reinterpret_cast<const char*>(prefix),2,0) == 2 &&
                ::send(client,reinterpret_cast<const char*>(packet.data()),
                       static_cast<int>(packet.size()),0) == static_cast<int>(packet.size());
        }
        if (!sent_ok) {
            result.failed.fetch_add(1);
            if (tcp) {
                closeSocket(client); client = invalid_socket;
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
                if (Clock::now() < end) connectClient();
            }
            continue;
        }
        result.sent.fetch_add(1);
        int received = 0;
        if (!tcp) {
            received = ::recv(client,reinterpret_cast<char*>(answer.data()),
                              static_cast<int>(answer.size()),0);
        } else {
            std::uint8_t prefix[2];
            const auto ok = readExact(client,prefix,2);
            const auto size = ok ? (static_cast<int>(prefix[0]) << 8) | prefix[1] : 0;
            if (ok && size >= 12 && size <= static_cast<int>(answer.size()))
                received = readExact(client,answer.data(),size) ? size : 0;
        }
        if (received < 12 || answer[0] != packet[0] || answer[1] != packet[1] ||
            !(answer[2] & 0x80u)) {
            result.failed.fetch_add(1);
            if (tcp) {
                closeSocket(client); client = invalid_socket;
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
                if (Clock::now() < end) connectClient();
            }
            continue;
        }
        result.received.fetch_add(1);
        std::lock_guard lock(result.mutex);
        result.latency.push_back(std::chrono::duration<double,std::milli>(Clock::now()-start).count());
    }
    closeSocket(client);
}
}

int main(int argc, char** argv) {
    if (argc < 5 || argc > 6) {
        std::cout << "Usage: dns_network_load_bench PORT NAME DURATION_MS CLIENTS [udp|tcp]\n";
        return argc == 1 ? 0 : 2;
    }
    try {
        const auto port = static_cast<std::uint16_t>(number(argv[1],65535));
        const auto duration = number(argv[3],3600000);
        const auto clients = number(argv[4],1024);
        const bool tcp = argc == 6 && std::string_view(argv[5]) == "tcp";
        if (argc == 6 && !tcp && std::string_view(argv[5]) != "udp")
            throw std::runtime_error("transport must be udp or tcp");
#ifdef _WIN32
        WSADATA data{};
        if (WSAStartup(MAKEWORD(2,2),&data)) throw std::runtime_error("Winsock startup failed");
#endif
        Result result;
        const auto end = Clock::now()+std::chrono::milliseconds(duration);
        std::vector<std::jthread> threads;
        for (std::uint32_t i=0; i<clients; ++i)
            threads.emplace_back(worker,port,std::string_view(argv[2]),end,std::ref(result),i,tcp);
        threads.clear();
        std::sort(result.latency.begin(),result.latency.end());
        const auto percentile = [&](double p) {
            return result.latency.empty() ? 0.0 : result.latency[static_cast<std::size_t>((result.latency.size()-1)*p)];
        };
        const auto qps = duration ? result.received.load()*1000.0/static_cast<double>(duration) : 0.0;
        std::cout << "sent=" << result.sent << " received=" << result.received
                  << " failed=" << result.failed << " qps=" << qps
                  << " p50_ms=" << percentile(.50) << " p95_ms=" << percentile(.95)
                  << " p99_ms=" << percentile(.99) << "\n";
#ifdef _WIN32
        WSACleanup();
#endif
        return result.received ? 0 : 1;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
