#include "core/Net.h"

#include <QtTest/QtTest>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "core/DnsMessage.h"
#include "core/ProxyProtocol.h"
#include "transports/PlainUpstream.h"

namespace {

constexpr DWORD kSocketTimeoutMs = 5000;
constexpr auto kPollInterval = std::chrono::milliseconds(50);

struct NativeSocket {
    explicit NativeSocket(SOCKET value = INVALID_SOCKET) : value(value) {}
    ~NativeSocket() {
        if (value != INVALID_SOCKET) closesocket(value);
    }
    NativeSocket(const NativeSocket&) = delete;
    NativeSocket& operator=(const NativeSocket&) = delete;
    SOCKET value;
};

void setTimeouts(SOCKET socket) {
    setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&kSocketTimeoutMs),
               sizeof(kSocketTimeoutMs));
    setsockopt(socket, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&kSocketTimeoutMs),
               sizeof(kSocketTimeoutMs));
}

bool readExact(SOCKET socket, uint8_t* output, size_t length) {
    while (length > 0) {
        const int received = ::recv(socket, reinterpret_cast<char*>(output),
                                    static_cast<int>((std::min)(length, size_t(65536))), 0);
        if (received <= 0) return false;
        output += received;
        length -= static_cast<size_t>(received);
    }
    return true;
}

bool writeExact(SOCKET socket, const uint8_t* data, size_t length) {
    while (length > 0) {
        const int sent = ::send(socket, reinterpret_cast<const char*>(data),
                                static_cast<int>((std::min)(length, size_t(65536))), 0);
        if (sent <= 0) return false;
        data += sent;
        length -= static_cast<size_t>(sent);
    }
    return true;
}

bool readDnsTcpFrame(SOCKET socket, dns::Bytes& query) {
    uint8_t prefix[2] = {};
    if (!readExact(socket, prefix, sizeof(prefix))) return false;
    const size_t length = (static_cast<size_t>(prefix[0]) << 8) | prefix[1];
    if (length < dns::kHeaderSize) return false;
    query.resize(length);
    return readExact(socket, query.data(), query.size());
}

bool writeDnsTcpFrame(SOCKET socket, const dns::Bytes& response) {
    if (response.size() > 0xFFFF) return false;
    const std::array<uint8_t, 2> prefix = {static_cast<uint8_t>(response.size() >> 8),
                                           static_cast<uint8_t>(response.size())};
    return writeExact(socket, prefix.data(), prefix.size()) &&
           writeExact(socket, response.data(), response.size());
}

class UdpDnsSink {
public:
    UdpDnsSink() {
        NativeSocket candidate(::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
        if (candidate.value == INVALID_SOCKET) {
            error_ = "cannot create local UDP socket";
            return;
        }
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        address.sin_port = 0;
        if (bind(candidate.value, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == SOCKET_ERROR) {
            error_ = "cannot bind local UDP socket";
            return;
        }
        int length = sizeof(address);
        if (getsockname(candidate.value, reinterpret_cast<sockaddr*>(&address), &length) == SOCKET_ERROR) {
            error_ = "cannot read local UDP socket address";
            return;
        }
        port_ = ntohs(address.sin_port);
        socket_ = candidate.value;
        candidate.value = INVALID_SOCKET;
        worker_ = std::thread([this] { run(); });
    }

    ~UdpDnsSink() {
        stopAndJoin();
        if (socket_ != INVALID_SOCKET) closesocket(socket_);
    }

    UdpDnsSink(const UdpDnsSink&) = delete;
    UdpDnsSink& operator=(const UdpDnsSink&) = delete;

    bool valid() const { return socket_ != INVALID_SOCKET; }
    const std::string& error() const { return error_; }
    uint16_t port() const { return port_; }
    bool receivedQuery() const { return receivedQuery_; }

    void stopAndJoin() {
        stop_.store(true, std::memory_order_relaxed);
        if (worker_.joinable()) worker_.join();
    }

private:
    void run() {
        while (!stop_.load(std::memory_order_relaxed)) {
            fd_set reads;
            FD_ZERO(&reads);
            FD_SET(socket_, &reads);
            const auto microseconds =
                std::chrono::duration_cast<std::chrono::microseconds>(kPollInterval).count();
            timeval timeout{0, static_cast<long>(microseconds)};
            const int ready = select(0, &reads, nullptr, nullptr, &timeout);
            if (ready <= 0) continue;

            std::array<uint8_t, 65535> buffer{};
            sockaddr_storage peer{};
            int peerLength = sizeof(peer);
            const int count = recvfrom(socket_, reinterpret_cast<char*>(buffer.data()),
                                       static_cast<int>(buffer.size()), 0,
                                       reinterpret_cast<sockaddr*>(&peer), &peerLength);
            if (count <= 0) continue;
            receivedQuery_ = true;
            if (count >= static_cast<int>(dns::kHeaderSize)) {
                buffer[2] |= 0x80; 
                sendto(socket_, reinterpret_cast<const char*>(buffer.data()), count, 0,
                       reinterpret_cast<const sockaddr*>(&peer), peerLength);
            }
            return;
        }
    }

    SOCKET socket_ = INVALID_SOCKET;
    uint16_t port_ = 0;
    std::string error_;
    std::atomic<bool> stop_{false};
    bool receivedQuery_ = false;
    std::thread worker_;
};

enum class Socks5Behavior { Normal, RejectMethods, RejectAuthentication };
enum class HttpBehavior {
    Normal, RefuseConnect, RequireAuthentication, CloseWithoutResponse,
    MalformedResponse, TruncatedResponse, GatewayFailure
};

class LocalProxy {
public:
    explicit LocalProxy(std::string type, Socks5Behavior socks5Behavior = Socks5Behavior::Normal,
                        HttpBehavior httpBehavior = HttpBehavior::Normal)
        : type_(std::move(type)), socks5Behavior_(socks5Behavior), httpBehavior_(httpBehavior) {
        NativeSocket candidate(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
        if (candidate.value == INVALID_SOCKET) {
            error_ = "cannot create local proxy socket";
            return;
        }
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        address.sin_port = 0;
        if (bind(candidate.value, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == SOCKET_ERROR ||
            listen(candidate.value, 1) == SOCKET_ERROR) {
            error_ = "cannot bind or listen on local proxy socket";
            return;
        }
        int length = sizeof(address);
        if (getsockname(candidate.value, reinterpret_cast<sockaddr*>(&address), &length) == SOCKET_ERROR) {
            error_ = "cannot read local proxy socket address";
            return;
        }
        port_ = ntohs(address.sin_port);
        listener_ = candidate.value;
        candidate.value = INVALID_SOCKET;
        worker_ = std::thread([this] { run(); });
    }

    ~LocalProxy() {
        stopAndJoin();
        if (listener_ != INVALID_SOCKET) closesocket(listener_);
    }

    LocalProxy(const LocalProxy&) = delete;
    LocalProxy& operator=(const LocalProxy&) = delete;

    bool valid() const { return listener_ != INVALID_SOCKET; }
    const std::string& error() const { return error_; }
    uint16_t port() const { return port_; }
    bool acceptedConnection() const { return accepted_; }
    bool completedTunnelAndDns() const { return completed_; }
    bool injectedSocks5Rejection() const { return rejectionInjected_; }
    bool receivedSocks5Credentials() const { return credentialsReceived_; }
    bool injectedHttpFailure() const { return httpFailureInjected_; }
    bool receivedHttpAuthorization() const { return httpAuthorizationReceived_; }
    const std::string& targetHost() const { return targetHost_; }
    uint16_t targetPort() const { return targetPort_; }
    const dns::Bytes& dnsQuery() const { return dnsQuery_; }

    void stopAndJoin() {
        stop_.store(true, std::memory_order_relaxed);
        if (worker_.joinable()) worker_.join();
    }

private:
    bool pollListener() {
        while (!stop_.load(std::memory_order_relaxed)) {
            fd_set reads;
            FD_ZERO(&reads);
            FD_SET(listener_, &reads);
            const auto microseconds =
                std::chrono::duration_cast<std::chrono::microseconds>(kPollInterval).count();
            timeval timeout{0, static_cast<long>(microseconds)};
            if (select(0, &reads, nullptr, nullptr, &timeout) > 0) return true;
        }
        return false;
    }

    bool socks5Handshake(SOCKET client) {
        uint8_t header[2] = {};
        if (!readExact(client, header, sizeof(header)) || header[0] != 5 || header[1] == 0) {
            error_ = "invalid SOCKS5 greeting";
            return false;
        }
        std::vector<uint8_t> methods(header[1]);
        if (!readExact(client, methods.data(), methods.size()) ||
            std::find(methods.begin(), methods.end(), uint8_t(0)) == methods.end()) {
            error_ = "SOCKS5 client did not offer no-auth";
            return false;
        }
        if (socks5Behavior_ == Socks5Behavior::RejectMethods) {
            const uint8_t methodChoice[] = {5, 0xFF};
            rejectionInjected_ = writeExact(client, methodChoice, sizeof(methodChoice));
            return false;
        }

        const uint8_t selectedMethod = socks5Behavior_ == Socks5Behavior::RejectAuthentication ? 2 : 0;
        if (selectedMethod == 2 && std::find(methods.begin(), methods.end(), selectedMethod) == methods.end()) {
            error_ = "SOCKS5 client did not offer username/password authentication";
            return false;
        }
        const uint8_t methodChoice[] = {5, selectedMethod};
        if (!writeExact(client, methodChoice, sizeof(methodChoice))) return false;

        if (selectedMethod == 2) {
            uint8_t authHeader[2] = {};
            if (!readExact(client, authHeader, sizeof(authHeader)) || authHeader[0] != 1 || authHeader[1] == 0) {
                error_ = "invalid SOCKS5 username/password authentication request";
                return false;
            }
            std::vector<uint8_t> username(authHeader[1]);
            if (!readExact(client, username.data(), username.size())) return false;
            uint8_t passwordLength = 0;
            if (!readExact(client, &passwordLength, sizeof(passwordLength)) || passwordLength == 0) {
                error_ = "invalid SOCKS5 password field";
                return false;
            }
            std::vector<uint8_t> password(passwordLength);
            if (!readExact(client, password.data(), password.size())) return false;
            credentialsReceived_ = true;

            if (socks5Behavior_ == Socks5Behavior::RejectAuthentication) {
                const uint8_t authRejected[] = {1, 1};
                rejectionInjected_ = writeExact(client, authRejected, sizeof(authRejected));
                return false;
            }
        }

        uint8_t request[4] = {};
        if (!readExact(client, request, sizeof(request)) || request[0] != 5 || request[1] != 1 || request[2] != 0) {
            error_ = "invalid SOCKS5 CONNECT request";
            return false;
        }
        if (request[3] == 1) {
            std::array<uint8_t, 6> endpoint{};
            if (!readExact(client, endpoint.data(), endpoint.size())) return false;
            char text[INET_ADDRSTRLEN] = {};
            if (!inet_ntop(AF_INET, endpoint.data(), text, sizeof(text))) return false;
            targetHost_ = text;
            targetPort_ = static_cast<uint16_t>((endpoint[4] << 8) | endpoint[5]);
        } else if (request[3] == 4) {
            std::array<uint8_t, 18> endpoint{};
            if (!readExact(client, endpoint.data(), endpoint.size())) return false;
            char text[INET6_ADDRSTRLEN] = {};
            if (!inet_ntop(AF_INET6, endpoint.data(), text, sizeof(text))) return false;
            targetHost_ = text;
            targetPort_ = static_cast<uint16_t>((endpoint[16] << 8) | endpoint[17]);
        } else if (request[3] == 3) {
            uint8_t size = 0;
            if (!readExact(client, &size, 1)) return false;
            std::vector<uint8_t> endpoint(static_cast<size_t>(size) + 2);
            if (!readExact(client, endpoint.data(), endpoint.size())) return false;
            targetHost_.assign(endpoint.begin(), endpoint.begin() + size);
            targetPort_ = static_cast<uint16_t>((endpoint[size] << 8) | endpoint[size + 1]);
        } else {
            error_ = "unsupported SOCKS5 address type";
            return false;
        }

        const uint8_t connectAccepted[] = {5, 0, 0, 1, 127, 0, 0, 1, 0, 0};
        return writeExact(client, connectAccepted, sizeof(connectAccepted));
    }

    bool httpHandshake(SOCKET client) {
        std::string request;
        request.reserve(256);
        while (request.size() < 8192 && request.find("\r\n\r\n") == std::string::npos) {
            char byte = 0;
            if (::recv(client, &byte, 1, 0) != 1) {
                error_ = "HTTP proxy did not receive a complete CONNECT request";
                return false;
            }
            request.push_back(byte);
        }
        if (request.find("CONNECT 127.0.0.1:") != 0) {
            error_ = "HTTP proxy received an unexpected CONNECT target";
            return false;
        }
        const size_t portStart = std::string("CONNECT 127.0.0.1:").size();
        const size_t portEnd = request.find(' ', portStart);
        if (portEnd == std::string::npos) return false;
        targetHost_ = "127.0.0.1";
        try {
            targetPort_ = static_cast<uint16_t>(std::stoul(request.substr(portStart, portEnd - portStart)));
        } catch (...) {
            error_ = "invalid HTTP CONNECT port";
            return false;
        }
        httpAuthorizationReceived_ = request.find("Proxy-Authorization:") != std::string::npos;

        if (httpBehavior_ == HttpBehavior::CloseWithoutResponse) {
            httpFailureInjected_ = true;
            return false;
        }
        if (httpBehavior_ == HttpBehavior::MalformedResponse) {
            static constexpr char response[] = "HTTP/1.1 2X2 Bad Gateway\r\n\r\n";
            httpFailureInjected_ = writeExact(client, reinterpret_cast<const uint8_t*>(response),
                                              sizeof(response) - 1);
            return false;
        }
        if (httpBehavior_ == HttpBehavior::TruncatedResponse) {
            static constexpr char response[] = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n";
            httpFailureInjected_ = writeExact(client, reinterpret_cast<const uint8_t*>(response),
                                              sizeof(response) - 1);
            return false;
        }
        if (httpBehavior_ == HttpBehavior::RefuseConnect ||
            httpBehavior_ == HttpBehavior::RequireAuthentication ||
            httpBehavior_ == HttpBehavior::GatewayFailure) {
            const int status = httpBehavior_ == HttpBehavior::RefuseConnect ? 403 :
                               httpBehavior_ == HttpBehavior::RequireAuthentication ? 407 : 502;
            const proxyproto::Bytes response = proxyproto::makeHttpResponse(status);
            httpFailureInjected_ = writeExact(client, response.data(), response.size());
            return false;
        }

        static constexpr char response[] = "HTTP/1.1 200 Connection Established\r\n\r\n";
        return writeExact(client, reinterpret_cast<const uint8_t*>(response), sizeof(response) - 1);
    }

    void run() {
        if (!pollListener()) return;
        NativeSocket client(accept(listener_, nullptr, nullptr));
        if (client.value == INVALID_SOCKET) return;
        accepted_ = true;
        setTimeouts(client.value);
        const bool tunneled = type_ == "socks5" ? socks5Handshake(client.value) : httpHandshake(client.value);
        if (!tunneled) {
            if (error_.empty() && !rejectionInjected_ && !httpFailureInjected_)
                error_ = "proxy negotiation failed before the scripted failure point";
            return;
        }
        if (!readDnsTcpFrame(client.value, dnsQuery_)) {
            if (error_.empty()) error_ = "proxy tunnel did not carry a framed DNS query";
            return;
        }
        dns::Bytes response = dnsQuery_;
        response[2] |= 0x80;
        completed_ = writeDnsTcpFrame(client.value, response);
        if (!completed_) error_ = "proxy could not return the framed DNS response";
    }

    std::string type_;
    Socks5Behavior socks5Behavior_ = Socks5Behavior::Normal;
    HttpBehavior httpBehavior_ = HttpBehavior::Normal;
    SOCKET listener_ = INVALID_SOCKET;
    uint16_t port_ = 0;
    std::string error_;
    std::atomic<bool> stop_{false};
    bool accepted_ = false;  // All observations below are read after joining the worker.
    bool completed_ = false;
    bool rejectionInjected_ = false;
    bool credentialsReceived_ = false;
    bool httpFailureInjected_ = false;
    bool httpAuthorizationReceived_ = false;
    std::string targetHost_;
    uint16_t targetPort_ = 0;
    dns::Bytes dnsQuery_;
    std::thread worker_;
};

dns::Bytes sampleQuery() {
    return {0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x04, 't', 'e', 's', 't', 0x00,
            0x00, 0x01, 0x00, 0x01};
}

}  // namespace

// The transport fixture does not exercise RTT probing; provide Upstream's key
// function locally so this target need not link the all-protocol factory.
bool Upstream::ping(uint32_t& rttMs, std::string& error) {
    rttMs = 0;
    error = "ping is not available in this test";
    return false;
}

class TestPlainUpstreamProxy : public QObject {
    Q_OBJECT

private slots:
    void initTestCase();
    void cleanupTestCase();
    void plainDnsUsesSocks5TunnelWithoutUdpLeak();
    void plainDnsUsesHttpTunnelWithoutUdpLeak();
    void socks5RejectsUnsupportedAuthenticationMethodWithoutUdpLeak();
    void socks5RejectsCredentialsWithoutUdpLeak();
    void httpConnectRefusalFailsWithoutUdpLeak();
    void httpProxyAuthenticationRequiredFailsWithoutCredentials();
    void httpProxyRejectsSuppliedCredentialsWithoutUdpLeak();
    void httpProxyCloseDuringConnectFailsWithoutUdpLeak();
    void httpProxyMalformedConnectResponseFailsWithoutUdpLeak();
    void httpProxyTruncatedConnectResponseFailsWithoutUdpLeak();
    void httpProxyGatewayFailureFailsWithoutUdpLeak();

private:
    void exerciseProxy(const std::string& type);
    void exerciseSocks5Failure(Socks5Behavior behavior, bool provideCredentials,
                               const std::string& expectedError);
    void exerciseHttpFailure(HttpBehavior behavior, bool provideCredentials,
                             const std::string& expectedError);
    bool winsockStarted_ = false;
};

void TestPlainUpstreamProxy::initTestCase() {
    WSADATA data{};
    const int result = WSAStartup(MAKEWORD(2, 2), &data);
    QCOMPARE(result, 0);
    winsockStarted_ = (result == 0);
}

void TestPlainUpstreamProxy::cleanupTestCase() {
    if (winsockStarted_) WSACleanup();
}

void TestPlainUpstreamProxy::plainDnsUsesSocks5TunnelWithoutUdpLeak() {
    exerciseProxy("socks5");
}

void TestPlainUpstreamProxy::plainDnsUsesHttpTunnelWithoutUdpLeak() {
    exerciseProxy("http");
}

void TestPlainUpstreamProxy::socks5RejectsUnsupportedAuthenticationMethodWithoutUdpLeak() {
    exerciseSocks5Failure(Socks5Behavior::RejectMethods, false, "requires authentication");
}

void TestPlainUpstreamProxy::socks5RejectsCredentialsWithoutUdpLeak() {
    exerciseSocks5Failure(Socks5Behavior::RejectAuthentication, true, "refused authentication");
}

void TestPlainUpstreamProxy::httpConnectRefusalFailsWithoutUdpLeak() {
    exerciseHttpFailure(HttpBehavior::RefuseConnect, false, "refused CONNECT with status 403");
}

void TestPlainUpstreamProxy::httpProxyAuthenticationRequiredFailsWithoutCredentials() {
    exerciseHttpFailure(HttpBehavior::RequireAuthentication, false, "requires authentication (407)");
}

void TestPlainUpstreamProxy::httpProxyRejectsSuppliedCredentialsWithoutUdpLeak() {
    exerciseHttpFailure(HttpBehavior::RequireAuthentication, true, "requires authentication (407)");
}

void TestPlainUpstreamProxy::httpProxyCloseDuringConnectFailsWithoutUdpLeak() {
    exerciseHttpFailure(HttpBehavior::CloseWithoutResponse, false, "did not return a CONNECT response");
}

void TestPlainUpstreamProxy::httpProxyMalformedConnectResponseFailsWithoutUdpLeak() {
    exerciseHttpFailure(HttpBehavior::MalformedResponse, false, "did not return a CONNECT response");
}

void TestPlainUpstreamProxy::httpProxyTruncatedConnectResponseFailsWithoutUdpLeak() {
    exerciseHttpFailure(HttpBehavior::TruncatedResponse, false, "did not return a CONNECT response");
}

void TestPlainUpstreamProxy::httpProxyGatewayFailureFailsWithoutUdpLeak() {
    exerciseHttpFailure(HttpBehavior::GatewayFailure, false, "refused CONNECT with status 502");
}

void TestPlainUpstreamProxy::exerciseSocks5Failure(Socks5Behavior behavior, bool provideCredentials,
                                                    const std::string& expectedError) {
    UdpDnsSink udpSink;
    QVERIFY2(udpSink.valid(), udpSink.error().c_str());
    LocalProxy proxy("socks5", behavior);
    QVERIFY2(proxy.valid(), proxy.error().c_str());

    UpstreamProxyConfig proxyConfig;
    proxyConfig.enabled = true;
    proxyConfig.type = "socks5";
    proxyConfig.address = "127.0.0.1";
    proxyConfig.port = proxy.port();
    if (provideCredentials) {
        proxyConfig.username = "test-user";
        proxyConfig.password = "test-password";
    }

    PlainUpstream upstream("loopback-plain-dns", "127.0.0.1:" + std::to_string(udpSink.port()), proxyConfig);
    const dns::Bytes query = sampleQuery();
    dns::Bytes response;
    std::string exchangeError;
    const bool exchanged = upstream.exchange(query, response, exchangeError);

    proxy.stopAndJoin();
    udpSink.stopAndJoin();

    QVERIFY2(!exchanged, "DNS exchange unexpectedly succeeded after the SOCKS5 rejection");
    QVERIFY2(proxy.acceptedConnection(), "plain DNS did not connect to the configured SOCKS5 proxy");
    QVERIFY2(proxy.injectedSocks5Rejection(), proxy.error().c_str());
    QVERIFY2(!proxy.completedTunnelAndDns(), "DNS was sent despite the rejected SOCKS5 negotiation");
    QVERIFY2(exchangeError.find(expectedError) != std::string::npos, exchangeError.c_str());
    if (provideCredentials) {
        QVERIFY2(proxy.receivedSocks5Credentials(), "proxy did not receive the username/password request");
    }
    QVERIFY2(!udpSink.receivedQuery(), "plain DNS leaked a UDP query after SOCKS5 negotiation failed");
}

void TestPlainUpstreamProxy::exerciseHttpFailure(HttpBehavior behavior, bool provideCredentials,
                                                  const std::string& expectedError) {
    UdpDnsSink udpSink;
    QVERIFY2(udpSink.valid(), udpSink.error().c_str());
    LocalProxy proxy("http", Socks5Behavior::Normal, behavior);
    QVERIFY2(proxy.valid(), proxy.error().c_str());

    UpstreamProxyConfig proxyConfig;
    proxyConfig.enabled = true;
    proxyConfig.type = "http";
    proxyConfig.address = "127.0.0.1";
    proxyConfig.port = proxy.port();
    if (provideCredentials) {
        proxyConfig.username = "invalid-user";
        proxyConfig.password = "invalid-password";
    }

    PlainUpstream upstream("loopback-plain-dns", "127.0.0.1:" + std::to_string(udpSink.port()), proxyConfig);
    const dns::Bytes query = sampleQuery();
    dns::Bytes response;
    std::string exchangeError;
    const bool exchanged = upstream.exchange(query, response, exchangeError);

    proxy.stopAndJoin();
    udpSink.stopAndJoin();

    QVERIFY2(!exchanged, "DNS exchange unexpectedly succeeded after the HTTP proxy failure");
    QVERIFY2(proxy.acceptedConnection(), "plain DNS did not connect to the configured HTTP proxy");
    QVERIFY2(proxy.injectedHttpFailure(), proxy.error().c_str());
    QVERIFY2(!proxy.completedTunnelAndDns(), "DNS was sent despite the failed HTTP CONNECT");
    QVERIFY2(exchangeError.find(expectedError) != std::string::npos, exchangeError.c_str());
    QCOMPARE(proxy.receivedHttpAuthorization(), provideCredentials);
    QVERIFY2(!udpSink.receivedQuery(), "plain DNS leaked a UDP query after HTTP proxy negotiation failed");
}

void TestPlainUpstreamProxy::exerciseProxy(const std::string& type) {
    UdpDnsSink udpSink;
    QVERIFY2(udpSink.valid(), udpSink.error().c_str());
    LocalProxy proxy(type);
    QVERIFY2(proxy.valid(), proxy.error().c_str());

    UpstreamProxyConfig proxyConfig;
    proxyConfig.enabled = true;
    proxyConfig.type = type;
    proxyConfig.address = "127.0.0.1";
    proxyConfig.port = proxy.port();

    PlainUpstream upstream("loopback-plain-dns", "127.0.0.1:" + std::to_string(udpSink.port()), proxyConfig);

    const dns::Bytes query = sampleQuery();
    dns::Bytes response;
    std::string exchangeError;
    const bool exchanged = upstream.exchange(query, response, exchangeError);

    proxy.stopAndJoin();
    udpSink.stopAndJoin();

    QVERIFY2(exchanged, exchangeError.c_str());
    QVERIFY2(proxy.acceptedConnection(), "plain DNS did not connect to the configured proxy");
    QVERIFY2(proxy.completedTunnelAndDns(), proxy.error().c_str());
    QCOMPARE(proxy.targetHost(), std::string("127.0.0.1"));
    QCOMPARE(proxy.targetPort(), udpSink.port());
    QCOMPARE(proxy.dnsQuery(), query);
    QVERIFY(dns::isResponseFor(response, query));
    QCOMPARE(response, [&query] {
        dns::Bytes expected = query;
        expected[2] |= 0x80;
        return expected;
    }());
    QVERIFY2(!udpSink.receivedQuery(), "plain DNS leaked a UDP query outside the proxy tunnel");
}

QTEST_GUILESS_MAIN(TestPlainUpstreamProxy)
#include "test_plainupstreamproxy.moc"
