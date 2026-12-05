#pragma once

#include <winsock2.h>

#include <string>

#include "transports/Upstream.h"

// Plain DNS uses UDP normally. With an upstream proxy configured, the transport
// sends DNS-over-TCP only through the proxy tunnel and never falls back to direct UDP.
class PlainUpstream final : public Upstream {
public:
    PlainUpstream(std::string name, const std::string& address, UpstreamProxyConfig proxy = {});

    bool exchange(const dns::Bytes& query, dns::Bytes& response, std::string& error) override;

private:
    std::string numericHost() const;
    uint16_t serverPort() const;
    bool udpExchange(const dns::Bytes& query, dns::Bytes& response, std::string& error) const;
    bool tcpExchange(const dns::Bytes& query, dns::Bytes& response, std::string& error) const;

    sockaddr_storage server_{};
    int length_ = 0;
};
