#include "core/Net.h"

#include <cstdlib>
#include <string>
#include <utility>
#include <vector>

#include "core/DnsMessage.h"
#include "transports/PlainUpstream.h"
#include "transports/ProxyTunnel.h"

namespace {

constexpr uint16_t kPlainPort = 53;
constexpr size_t kMaxUdpReply = 4096;

}  // namespace

PlainUpstream::PlainUpstream(std::string name, const std::string& address, UpstreamProxyConfig proxy)
    : Upstream(std::move(name), "plain", std::move(proxy)) {
    parseEndpoint(address, kPlainPort, server_, length_);
}

std::string PlainUpstream::numericHost() const {
    char host[NI_MAXHOST] = {};
    return getnameinfo(reinterpret_cast<const sockaddr*>(&server_), length_, host, sizeof(host), nullptr, 0,
                       NI_NUMERICHOST) == 0
               ? std::string(host)
               : std::string();
}

uint16_t PlainUpstream::serverPort() const {
    char service[16] = {};
    if (getnameinfo(reinterpret_cast<const sockaddr*>(&server_), length_, nullptr, 0, service,
                    sizeof(service), NI_NUMERICSERV) != 0)
        return kPlainPort;
    return static_cast<uint16_t>(std::atoi(service));
}

bool PlainUpstream::exchange(const dns::Bytes& query, dns::Bytes& response, std::string& error) {
    if (query.size() < dns::kHeaderSize) {
        error = "query is too short";
        return false;
    }
    if (upstreamProxy().enabled) {
        return tcpExchange(query, response, error);
    }
    if (!udpExchange(query, response, error)) {
        return false;
    }
    if ((response[2] & 0x02) != 0) {
        return tcpExchange(query, response, error);
    }
    return true;
}

bool PlainUpstream::udpExchange(const dns::Bytes& query, dns::Bytes& response, std::string& error) const {
    Socket sock = openConnected(server_, length_, SOCK_DGRAM, IPPROTO_UDP, error);
    if (!sock.valid()) {
        return false;
    }
    const int size = static_cast<int>(query.size());
    if (::send(sock.get(), reinterpret_cast<const char*>(query.data()), size, 0) != size) {
        error = "cannot send query over UDP (error " + std::to_string(WSAGetLastError()) + ")";
        return false;
    }

    const NetClock::time_point deadline = NetClock::now() + kNetTimeout;
    std::vector<char> buffer(kMaxUdpReply);
    for (;;) {
        if (NetClock::now() >= deadline) {
            error = "no reply before the timeout";
            return false;
        }
        setReceiveDeadline(sock.get(), deadline);
        const int received = ::recv(sock.get(), buffer.data(), static_cast<int>(buffer.size()), 0);
        if (received <= 0) {
            error = "no reply (error " + std::to_string(WSAGetLastError()) + ")";
            return false;
        }
        response.assign(buffer.begin(), buffer.begin() + received);
        // Packets that do not echo the query are stray and skipped.
        if (dns::isResponseFor(response, query)) {
            return true;
        }
    }
}

bool PlainUpstream::tcpExchange(const dns::Bytes& query, dns::Bytes& response, std::string& error) const {
    if (query.size() > 0xFFFF) {
        error = "query is too large for TCP";
        return false;
    }
    // A configured upstream proxy is applied here and never bypassed: falling back to a
    // direct connection would leak the query around the corporate proxy.
    Socket sock = upstreamProxy().enabled
        ? openProxyTunnel(upstreamProxy(), numericHost(), serverPort(), error)
        : openConnected(server_, length_, SOCK_STREAM, IPPROTO_TCP, error);
    if (!sock.valid()) {
        return false;
    }
    dns::Bytes framed = {static_cast<uint8_t>(query.size() >> 8), static_cast<uint8_t>(query.size())};
    framed.insert(framed.end(), query.begin(), query.end());
    if (!sendAll(sock.get(), framed.data(), framed.size())) {
        error = "cannot send query over TCP";
        return false;
    }

    uint8_t prefix[2] = {};
    if (!recvAll(sock.get(), prefix, sizeof(prefix))) {
        error = "no reply over TCP";
        return false;
    }
    const size_t length = (static_cast<size_t>(prefix[0]) << 8) | prefix[1];
    if (length < dns::kHeaderSize) {
        error = "TCP reply is too short";
        return false;
    }
    response.resize(length);
    if (!recvAll(sock.get(), response.data(), length)) {
        error = "TCP reply is incomplete";
        return false;
    }
    if (!dns::isResponseFor(response, query)) {
        error = "TCP reply does not match the query";
        return false;
    }
    return true;
}
