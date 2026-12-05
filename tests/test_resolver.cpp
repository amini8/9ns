#include <QtTest/QtTest>

#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "core/Logger.h"
#include "core/Resolver.h"

namespace {
class AddressFallbackUpstream : public Upstream {
public:
    explicit AddressFallbackUpstream(const UpstreamConfig& config) : Upstream(config.name, config.type) {}

    bool exchange(const dns::Bytes& query, dns::Bytes& response, std::string& error) override {
        dns::Query parsed;
        if (!dns::parseQuery(query, parsed)) {
            error = "fake upstream received an invalid query";
            return false;
        }
        if (parsed.type == dns::kTypeAaaa && parsed.name == "bogus.example") {
            response = dns::makeErrorResponse(query, parsed, dns::kRcodeServFail);
            return true;
        }
        if (parsed.type == dns::kTypeAaaa) {
            error = "simulated temporary IPv6 upstream failure";
            return false;
        }
        if (parsed.type == dns::kTypeA) {
            response = dns::makeLocalIpResponse(query, parsed, "192.0.2.44");
            return !response.empty();
        }
        error = "fake upstream received an unsupported query type";
        return false;
    }
};

}  
std::unique_ptr<Upstream> Upstream::create(const UpstreamConfig& config, const UpstreamProxyConfig&) {
    return std::make_unique<AddressFallbackUpstream>(config);
}

bool Upstream::ping(uint32_t& rttMs, std::string& error) {
    rttMs = 0;
    error = "ping is not available in this test";
    return false;
}

class TestResolver : public QObject {
    Q_OBJECT

private slots:
    void familyScopedBlockAllowsTheOtherFamily();
    void bothBlockedFamiliesRejectEveryMode();
    void mixedBlockModesRemainIndependentAcrossFamilies();
    void transientIpv6FailureAllowsIpv4PartialResult();
    void dnssecBogusIpv6FailureDoesNotAllowIpv4Fallback();
};

void TestResolver::familyScopedBlockAllowsTheOtherFamily() {
    const std::vector<std::string> modes = {"nxdomain", "null_ip", "refused", "drop"};
    const std::vector<std::string> blockedTypes = {"A", "AAAA"};

    for (const std::string& mode : modes) {
        for (const std::string& blockedType : blockedTypes) {
            Config config;
            RuleConfig block;
            block.name = "family block";
            block.hostnames = {"blocked.example"};
            block.action = "block";
            block.blockMode = mode;
            block.queryType = blockedType;
            config.rules.push_back(block);

            RuleConfig local;
            local.name = "allowed family local address";
            local.hostnames = {"blocked.example"};
            local.action = "local";
            local.queryType = blockedType == "A" ? "AAAA" : "A";
            local.localIp = blockedType == "A" ? "2001:db8::1" : "192.0.2.1";
            config.rules.push_back(local);

            Logger logger;
            Resolver resolver(config, logger);
            std::vector<ResolveEvent> events;
            resolver.setEventSink([&events](const ResolveEvent& event) { events.push_back(event); });

            std::vector<std::string> addresses;
            QVERIFY(resolver.resolveAddresses("blocked.example", "127.0.0.1", addresses) ==
                    LookupVerdict::Allowed);
            QCOMPARE(addresses.size(), size_t(1));
            const std::string expected = blockedType == "A" ? "2001:db8::1" : "192.0.2.1";
            QCOMPARE(QString::fromStdString(addresses.front()), QString::fromStdString(expected));

            QCOMPARE(events.size(), size_t(2));
            QCOMPARE(events[0].queryType, uint16_t(dns::kTypeA));
            QCOMPARE(events[1].queryType, uint16_t(dns::kTypeAaaa));
            const size_t blockedIndex = blockedType == "A" ? 0 : 1;
            const size_t allowedIndex = 1 - blockedIndex;
            QCOMPARE(QString::fromStdString(events[blockedIndex].action), QString("Blocked"));
            QCOMPARE(QString::fromStdString(events[allowedIndex].action), QString("Local"));
        }
    }
}

void TestResolver::bothBlockedFamiliesRejectEveryMode() {
    const std::vector<std::string> modes = {"nxdomain", "null_ip", "refused", "drop"};

    for (const std::string& mode : modes) {
        Config config;
        for (const std::string& type : {std::string("A"), std::string("AAAA")}) {
            RuleConfig rule;
            rule.name = "block " + type;
            rule.hostnames = {"blocked.example"};
            rule.action = "block";
            rule.blockMode = mode;
            rule.queryType = type;
            config.rules.push_back(rule);
        }

        Logger logger;
        Resolver resolver(config, logger);
        std::vector<ResolveEvent> events;
        resolver.setEventSink([&events](const ResolveEvent& event) { events.push_back(event); });

        std::vector<std::string> addresses;
        QVERIFY(resolver.resolveAddresses("blocked.example", "127.0.0.1", addresses) ==
                LookupVerdict::Blocked);
        QVERIFY(addresses.empty());
        QCOMPARE(events.size(), size_t(2));
        QCOMPARE(QString::fromStdString(events[0].action), QString("Blocked"));
        QCOMPARE(QString::fromStdString(events[1].action), QString("Blocked"));
        if (mode == "drop") {
            QVERIFY(events[0].response.empty());
            QVERIFY(events[1].response.empty());
        } else {
            QVERIFY(!events[0].response.empty());
            QVERIFY(!events[1].response.empty());
        }
    }
}

void TestResolver::mixedBlockModesRemainIndependentAcrossFamilies() {
    const std::vector<std::string> modes = {"nxdomain", "null_ip", "refused", "drop"};
    for (const std::string& aMode : modes) {
        for (const std::string& aaaaMode : modes) {
            Config config;
            for (const auto& entry : {std::pair<std::string, std::string>{"A", aMode}, {"AAAA", aaaaMode}}) {
                RuleConfig rule;
                rule.name = "block " + entry.first;
                rule.hostnames = {"mixed.example"};
                rule.action = "block";
                rule.blockMode = entry.second;
                rule.queryType = entry.first;
                config.rules.push_back(std::move(rule));
            }

            Logger logger;
            Resolver resolver(config, logger);
            std::vector<ResolveEvent> events;
            resolver.setEventSink([&events](const ResolveEvent& event) { events.push_back(event); });
            std::vector<std::string> addresses;
            QCOMPARE(resolver.resolveAddresses("mixed.example", "127.0.0.1", addresses), LookupVerdict::Blocked);
            QVERIFY(addresses.empty());
            QCOMPARE(events.size(), size_t(2));

            const std::vector<std::string> expectedModes = {aMode, aaaaMode};
            for (size_t i = 0; i < events.size(); ++i) {
                QCOMPARE(events[i].action, std::string("Blocked"));
                if (expectedModes[i] == "drop") {
                    QVERIFY(events[i].response.empty());
                    continue;
                }
                QVERIFY(events[i].response.size() >= 4);
                const uint8_t expectedRcode = expectedModes[i] == "nxdomain" ? 3
                                              : expectedModes[i] == "refused" ? 5 : 0;
                QCOMPARE(static_cast<uint8_t>(events[i].response[3] & 0x0F), expectedRcode);
            }
        }
    }
}

void TestResolver::transientIpv6FailureAllowsIpv4PartialResult() {
    Config config;
    config.dnssecValidation = true;
    config.defaultTarget = "fake";
    UpstreamConfig upstream;
    upstream.name = "fake";
    upstream.type = "plain";
    config.upstreams.push_back(upstream);

    Logger logger;
    Resolver resolver(config, logger);
    std::vector<ResolveEvent> events;
    resolver.setEventSink([&events](const ResolveEvent& event) { events.push_back(event); });
    std::vector<std::string> addresses;

    QCOMPARE(resolver.resolveAddresses("partial.example", "127.0.0.1", addresses),
             LookupVerdict::PartialAllowed);
    QCOMPARE(addresses.size(), size_t(1));
    QCOMPARE(QString::fromStdString(addresses.front()), QStringLiteral("192.0.2.44"));
    QCOMPARE(events.size(), size_t(2));
    QCOMPARE(events[0].queryType, uint16_t(dns::kTypeA));
    QCOMPARE(events[0].action, std::string("Resolved"));
    QCOMPARE(events[1].queryType, uint16_t(dns::kTypeAaaa));
    QCOMPARE(events[1].action, std::string("Error"));
}

void TestResolver::dnssecBogusIpv6FailureDoesNotAllowIpv4Fallback() {
    Config config;
    config.dnssecValidation = true;
    config.defaultTarget = "fake";
    UpstreamConfig upstream;
    upstream.name = "fake";
    upstream.type = "plain";
    config.upstreams.push_back(upstream);

    Logger logger;
    Resolver resolver(config, logger);
    std::vector<ResolveEvent> events;
    resolver.setEventSink([&events](const ResolveEvent& event) { events.push_back(event); });
    std::vector<std::string> addresses;

    QCOMPARE(resolver.resolveAddresses("bogus.example", "127.0.0.1", addresses), LookupVerdict::Failed);
    QVERIFY(addresses.empty());
    QCOMPARE(events.size(), size_t(2));
    QCOMPARE(events[0].action, std::string("Resolved"));
    QCOMPARE(events[1].action, std::string("Bogus"));
}

QTEST_GUILESS_MAIN(TestResolver)
#include "test_resolver.moc"
