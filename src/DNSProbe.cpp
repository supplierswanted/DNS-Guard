#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

#include "dnsguard/DNSProbe.hpp"
#include "dnsguard/DNSParser.hpp"
#include "dnsguard/DNSProxy.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <span>
#include <stdexcept>
#include <string>
#include <system_error>
#include <variant>
#include <vector>

namespace dnsguard {
namespace {
#ifdef _WIN32
using NativeSocket = SOCKET;
constexpr NativeSocket invalid_socket = INVALID_SOCKET;
using SocketLength = int;
void closeSocket(NativeSocket socket) { if (socket != invalid_socket) closesocket(socket); }
int lastSocketError() { return WSAGetLastError(); }

class WinsockSession {
public:
    WinsockSession() {
        WSADATA data{};
        const auto result=WSAStartup(MAKEWORD(2,2),&data);
        if (result!=0)
            throw std::system_error(result,std::system_category(),"WSAStartup for DNS query");
    }
    ~WinsockSession() { WSACleanup(); }
};
#else
using NativeSocket = int;
constexpr NativeSocket invalid_socket = -1;
using SocketLength = socklen_t;
void closeSocket(NativeSocket socket) { if (socket != invalid_socket) ::close(socket); }
int lastSocketError() { return errno; }
#endif

class Socket {
public:
    explicit Socket(NativeSocket value) : value_(value) {}
    ~Socket() { closeSocket(value_); }
    Socket(const Socket&)=delete;
    Socket& operator=(const Socket&)=delete;
    [[nodiscard]] NativeSocket get() const { return value_; }
private:
    NativeSocket value_;
};

std::string normalizeDomain(std::string_view input) {
    if (input.empty() || input.size()>253)
        throw std::invalid_argument("domain must contain 1 to 253 ASCII characters");
    std::string domain(input);
    if (domain.back()=='.') domain.pop_back();
    if (domain.empty() || domain.size()>253)
        throw std::invalid_argument("domain has an invalid length");
    std::size_t label_length=0;
    for (std::size_t i=0; i<domain.size(); ++i) {
        const auto value=static_cast<unsigned char>(domain[i]);
        if (value=='.') {
            if (label_length==0 || label_length>63)
                throw std::invalid_argument("domain contains an invalid label");
            label_length=0;
            continue;
        }
        if (!((value>='a' && value<='z') || (value>='A' && value<='Z') ||
              (value>='0' && value<='9') || value=='-' || value=='_'))
            throw std::invalid_argument("domain must use ASCII letters, digits, hyphens, or underscores");
        if (++label_length>63)
            throw std::invalid_argument("domain label exceeds 63 characters");
        domain[i]=static_cast<char>(std::tolower(value));
    }
    if (label_length==0) throw std::invalid_argument("domain has an empty final label");
    return domain;
}

std::vector<std::uint8_t> makeQuery(std::string_view domain, std::uint16_t id) {
    std::vector<std::uint8_t> packet{
        static_cast<std::uint8_t>(id>>8),static_cast<std::uint8_t>(id),
        1,0,0,1,0,0,0,0,0,0
    };
    std::size_t start=0;
    while (start<domain.size()) {
        const auto end=domain.find('.',start);
        const auto length=(end==std::string_view::npos ? domain.size() : end)-start;
        packet.push_back(static_cast<std::uint8_t>(length));
        for (std::size_t index=start; index<start+length; ++index)
            packet.push_back(static_cast<std::uint8_t>(domain[index]));
        if (end==std::string_view::npos) break;
        start=end+1;
    }
    packet.push_back(0);
    packet.insert(packet.end(),{0,1,0,1});
    return packet;
}

void setReceiveTimeout(NativeSocket socket, unsigned timeout_ms) {
#ifdef _WIN32
    const DWORD value=timeout_ms;
    if (setsockopt(socket,SOL_SOCKET,SO_RCVTIMEO,
                   reinterpret_cast<const char*>(&value),sizeof(value))!=0)
        throw std::system_error(lastSocketError(),std::system_category(),
                                "setsockopt(SO_RCVTIMEO)");
#else
    const timeval value{static_cast<time_t>(timeout_ms/1000),
                        static_cast<suseconds_t>((timeout_ms%1000)*1000)};
    if (setsockopt(socket,SOL_SOCKET,SO_RCVTIMEO,&value,sizeof(value))!=0)
        throw std::system_error(lastSocketError(),std::generic_category(),
                                "setsockopt(SO_RCVTIMEO)");
#endif
}
}

DNSProbeResult queryConfiguredListener(const ProxyConfig& config,
                                       std::string_view input,
                                       unsigned timeout_ms) {
    if (!timeout_ms || timeout_ms>10000)
        throw std::invalid_argument("DNS query timeout must be between 1 and 10000 milliseconds");
    sockaddr_in destination{};
    destination.sin_family=AF_INET;
#ifdef _WIN32
    const auto address_parsed=InetPtonA(AF_INET,config.listen_ipv4.c_str(),
                                        &destination.sin_addr);
#else
    const auto address_parsed=inet_pton(AF_INET,config.listen_ipv4.c_str(),
                                        &destination.sin_addr);
#endif
    if (address_parsed!=1)
        throw std::invalid_argument("configured DNS listener is not a valid IPv4 address");
    if ((ntohl(destination.sin_addr.s_addr)&0xff000000u)!=0x7f000000u)
        throw std::invalid_argument("DNS query verification is restricted to IPv4 loopback");
    destination.sin_port=htons(config.listen_port);

    const auto domain=normalizeDomain(input);
    static std::atomic<std::uint32_t> next_id{
        static_cast<std::uint32_t>(
            std::chrono::steady_clock::now().time_since_epoch().count())};
    const auto id=static_cast<std::uint16_t>(
        next_id.fetch_add(1,std::memory_order_relaxed));
    const auto request=makeQuery(domain,id);
    const auto parsed_request=parseDNSMessage(request);
    const auto* query_message=std::get_if<DNSMessage>(&parsed_request);
    if (!query_message || query_message->questions.size()!=1)
        throw std::logic_error("failed to construct a DNS query");
#ifdef _WIN32
    WinsockSession winsock;
#endif
    Socket socket(::socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP));
    if (socket.get()==invalid_socket)
        throw std::system_error(lastSocketError(),
#ifdef _WIN32
                                std::system_category(),
#else
                                std::generic_category(),
#endif
                                "creating DNS query socket");
    setReceiveTimeout(socket.get(),timeout_ms);
    const auto sent=::sendto(socket.get(),
        reinterpret_cast<const char*>(request.data()),
        static_cast<int>(request.size()),0,
        reinterpret_cast<const sockaddr*>(&destination),sizeof(destination));
    if (sent!=static_cast<decltype(sent)>(request.size()))
        throw std::system_error(lastSocketError(),
#ifdef _WIN32
                                std::system_category(),
#else
                                std::generic_category(),
#endif
                                "sending DNS query");

    std::array<std::uint8_t,65535> response{};
    sockaddr_in source{};
    SocketLength source_length=sizeof(source);
    const auto received=::recvfrom(socket.get(),
        reinterpret_cast<char*>(response.data()),
        static_cast<int>(response.size()),0,
        reinterpret_cast<sockaddr*>(&source),&source_length);
    if (received<0)
        throw std::system_error(lastSocketError(),
#ifdef _WIN32
                                std::system_category(),
#else
                                std::generic_category(),
#endif
                                "receiving DNS response");
    if (source.sin_addr.s_addr!=destination.sin_addr.s_addr ||
        source.sin_port!=destination.sin_port)
        throw std::runtime_error("DNS response came from an unexpected endpoint");

    const auto parsed=parseDNSMessage(std::span<const std::uint8_t>(
        response.data(),static_cast<std::size_t>(received)));
    const auto* message=std::get_if<DNSMessage>(&parsed);
    if (!message) throw std::runtime_error("configured listener returned a malformed DNS response");
    if (message->header.id!=id || !message->header.qr || message->header.opcode!=0 ||
        message->questions.size()!=1 ||
        message->questions.front().type!=1 || message->questions.front().qclass!=1 ||
        !sameName(message->questions.front().name,query_message->questions.front().name))
        throw std::runtime_error("configured listener returned a mismatched DNS response");
    const auto has_null_ipv4=std::any_of(message->answers.begin(),message->answers.end(),
        [](const Record& record) {
            const auto* address=std::get_if<IPv4>(&record.data);
            return record.type==1 && address &&
                std::all_of(address->begin(),address->end(),
                            [](std::uint8_t octet) { return octet==0; });
        });
    return {message->responseCode(),message->answers.size(),message->header.tc,
            has_null_ipv4};
}
}
