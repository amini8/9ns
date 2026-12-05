#include <QtTest/QtTest>

#include <stdexcept>
#include <string>

#include "transports/ProxyTunnel.h"

class TestProxyTunnel : public QObject {
    Q_OBJECT

private slots:
    void endpoints() {
        std::string host;
        uint16_t port = 0;
        parseTunnelEndpoint("proxy.corp.example", 8080, host, port);
        QCOMPARE(host, std::string("proxy.corp.example"));
        QCOMPARE(port, uint16_t(8080));
        parseTunnelEndpoint("10.1.2.3:3128", 8080, host, port);
        QCOMPARE(host, std::string("10.1.2.3"));
        QCOMPARE(port, uint16_t(3128));
        parseTunnelEndpoint("[::1]:9050", 8080, host, port);
        QCOMPARE(host, std::string("::1"));
        QCOMPARE(port, uint16_t(9050));
        parseTunnelEndpoint("[2001:db8::1]", 8080, host, port);
        QCOMPARE(host, std::string("2001:db8::1"));
        QCOMPARE(port, uint16_t(8080));
        for (const char* bad : {"", "host:", "host:0", "host:70000", "[::1", "host:12x",
                                "http://proxy", "[::1]:70000", "host/path"})
            QVERIFY_EXCEPTION_THROWN(parseTunnelEndpoint(bad, 8080, host, port), std::runtime_error);
    }

    void winHttpNameRejectsSocks() {
        UpstreamProxyConfig proxy;
        proxy.enabled = true;
        proxy.type = "socks5";
        proxy.address = "127.0.0.1";
        proxy.port = 1080;
        std::wstring name;
        std::string error;
        QVERIFY(!winHttpProxyName(proxy, 8080, name, error));
        QVERIFY(error.find("cannot carry this transport") != std::string::npos);
    }
};

QTEST_MAIN(TestProxyTunnel)
#include "test_proxytunnel.moc"
