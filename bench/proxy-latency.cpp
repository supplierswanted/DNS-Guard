#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#endif
#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
using Clock = std::chrono::steady_clock;
#ifdef _WIN32
using Socket = SOCKET;
constexpr Socket invalid_socket = INVALID_SOCKET;
void closeSocket(Socket value) { closesocket(value); }
#else
using Socket = int;
constexpr Socket invalid_socket = -1;
void closeSocket(Socket value) { close(value); }
#endif

unsigned long number(std::string_view text, unsigned long limit) {
    unsigned long value = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data()+text.size(), value);
    if (error != std::errc{} || end != text.data()+text.size() || value == 0 || value > limit)
        throw std::runtime_error("invalid numeric argument");
    return value;
}

std::vector<std::uint8_t> question(std::string_view name) {
    std::vector<std::uint8_t> result{0,0,1,0,0,1,0,0,0,0,0,0};
    if (name.empty() || name.size() > 253) throw std::runtime_error("invalid name");
    while (!name.empty()) {
        const auto dot = name.find('.');
        const auto size = dot == name.npos ? name.size() : dot;
        if (!size || size > 63) throw std::runtime_error("invalid label");
        result.push_back(static_cast<std::uint8_t>(size));
        for (std::size_t i=0; i<size; ++i) result.push_back(static_cast<std::uint8_t>(name[i]));
        name.remove_prefix(size);
        if (!name.empty()) name.remove_prefix(1);
    }
    result.insert(result.end(),{0,0,1,0,1});
    return result;
}
}

int main(int argc, char** argv) {
    if (argc == 1) {
        std::cout << "Usage: dns_loopback_bench PORT BLOCKED_NAME COUNT\n";
        return 0;
    }
    if (argc != 4) {
        std::cerr << "Usage: dns_loopback_bench PORT BLOCKED_NAME COUNT\n";
        return 2;
    }
    try {
        const auto port = number(argv[1],65535);
        const auto count = number(argv[3],1000000);
#ifdef _WIN32
        WSADATA data{};
        if (WSAStartup(MAKEWORD(2,2),&data)) throw std::runtime_error("Winsock startup failed");
#endif
        const auto socket = ::socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);
        if (socket == invalid_socket) throw std::runtime_error("UDP socket failed");
        sockaddr_in endpoint{};
        endpoint.sin_family = AF_INET;
        endpoint.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        endpoint.sin_port = htons(static_cast<std::uint16_t>(port));
        if (::connect(socket,reinterpret_cast<sockaddr*>(&endpoint),sizeof(endpoint)))
            throw std::runtime_error("UDP connect failed");
#ifdef _WIN32
        DWORD timeout = 2000;
        if (setsockopt(socket,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<char*>(&timeout),sizeof(timeout)))
#else
        timeval timeout{2,0};
        if (setsockopt(socket,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout)))
#endif
            throw std::runtime_error("socket timeout failed");
        auto request = question(argv[2]);
        std::vector<double> samples;
        samples.reserve(count);
        std::uint8_t answer[4096];
        const auto overall = Clock::now();
        for (unsigned long i=0; i<count; ++i) {
            request[0] = static_cast<std::uint8_t>(i >> 8);
            request[1] = static_cast<std::uint8_t>(i);
            const auto start = Clock::now();
            if (::send(socket,reinterpret_cast<const char*>(request.data()),
                       static_cast<int>(request.size()),0) != static_cast<int>(request.size()))
                throw std::runtime_error("DNS send failed");
            const auto length = ::recv(socket,reinterpret_cast<char*>(answer),sizeof(answer),0);
            if (length < 12 || answer[0] != request[0] || answer[1] != request[1] ||
                (answer[2] & 0x80) == 0 || (answer[3] & 0x0f) != 5)
                throw std::runtime_error("DNS answer mismatch or not REFUSED");
            samples.push_back(std::chrono::duration<double,std::milli>(Clock::now()-start).count());
        }
        const auto seconds = std::chrono::duration<double>(Clock::now()-overall).count();
        std::sort(samples.begin(),samples.end());
        const auto percentile = [&](double fraction) {
            return samples[static_cast<std::size_t>((samples.size()-1)*fraction)];
        };
        std::cout << "queries=" << count << " p50_ms=" << percentile(0.50)
                  << " p95_ms=" << percentile(0.95) << " p99_ms=" << percentile(0.99)
                  << " qps=" << count/seconds << " failures=0\n";
        closeSocket(socket);
#ifdef _WIN32
        WSACleanup();
#endif
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
