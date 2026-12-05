#include <QtTest/QtTest>

#include <QApplication>
#include <QComboBox>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QSpinBox>

#include <memory>
#include <vector>

#include "core/Config.h"
#include "core/SystemDns.h"
#include "transports/Upstream.h"
#include "ui/RuleDialog.h"
#include "ui/ServerDialog.h"
#include "ui/WizardDialog.h"

std::unique_ptr<Upstream> Upstream::create(const UpstreamConfig&, const UpstreamProxyConfig&) {
    return nullptr;
}

std::vector<UpstreamConfig> publicDnsPresets() {
    return {};
}

Config defaultConfig() {
    return {};
}

namespace {

class ApplicationLayoutDirectionGuard {
public:
    ApplicationLayoutDirectionGuard() : original_(QApplication::layoutDirection()) {}
    ~ApplicationLayoutDirectionGuard() { QApplication::setLayoutDirection(original_); }

    ApplicationLayoutDirectionGuard(const ApplicationLayoutDirectionGuard&) = delete;
    ApplicationLayoutDirectionGuard& operator=(const ApplicationLayoutDirectionGuard&) = delete;

private:
    Qt::LayoutDirection original_;
};

} 

class TestTechnicalInputs : public QObject {
    Q_OBJECT

private slots:
    void technicalFieldsRemainLeftToRightUnderRtl();
};

void TestTechnicalInputs::technicalFieldsRemainLeftToRightUnderRtl() {
    const ApplicationLayoutDirectionGuard restoreDirection;
    QApplication::setLayoutDirection(Qt::RightToLeft);

    UpstreamConfig serverConfig;
    serverConfig.name = "test";
    serverConfig.type = "dot";
    serverConfig.address = "dns.example:853";
    serverConfig.bootstrapIps = {"192.0.2.1", "2001:db8::1"};
    serverConfig.sni = "dns.example";
    serverConfig.proxy = "https://relay.example/odoh";
    ServerDialog server(serverConfig);
    auto* serverProtocol = server.findChild<QComboBox*>(QStringLiteral("serverProtocol"));
    auto* serverPort = server.findChild<QSpinBox*>(QStringLiteral("serverPort"));
    QVERIFY(serverProtocol && serverPort);
    QCOMPARE(serverProtocol->layoutDirection(), Qt::LeftToRight);
    QCOMPARE(serverPort->layoutDirection(), Qt::LeftToRight);
    for (const QString& name : {QStringLiteral("serverAddress"), QStringLiteral("serverBootstrapIps"),
                                QStringLiteral("serverSni"), QStringLiteral("serverProxyUrl")}) {
        auto* field = server.findChild<QLineEdit*>(name);
        QVERIFY2(field, qPrintable(name));
        QCOMPARE(field->layoutDirection(), Qt::LeftToRight);
    }

    WizardDialog wizard;
    auto* customProtocol = wizard.findChild<QComboBox*>(QStringLiteral("customUpstreamProtocol"));
    auto* customAddress = wizard.findChild<QLineEdit*>(QStringLiteral("customUpstreamAddress"));
    QVERIFY(customProtocol && customAddress);
    QCOMPARE(customProtocol->layoutDirection(), Qt::LeftToRight);
    QCOMPARE(customAddress->layoutDirection(), Qt::LeftToRight);

    RuleConfig rule;
    rule.name = "test rule";
    rule.hostnames = {"*.example.com"};
    rule.hostsFile = "C:/dns/hosts.txt";
    rule.localIp = "2001:db8::2";
    const std::vector<UpstreamConfig> upstreams;
    const std::vector<PoolConfig> pools;
    const std::vector<InterfaceInfo> interfaces;
    RuleDialog ruleDialog(rule, upstreams, pools, interfaces);
    auto* hostnames = ruleDialog.findChild<QPlainTextEdit*>(QStringLiteral("ruleHostnames"));
    auto* hostsFile = ruleDialog.findChild<QLineEdit*>(QStringLiteral("ruleHostsFile"));
    auto* localIp = ruleDialog.findChild<QLineEdit*>(QStringLiteral("ruleLocalIp"));
    auto* queryType = ruleDialog.findChild<QComboBox*>(QStringLiteral("queryTypeCombo"));
    QVERIFY(hostnames && hostsFile && localIp && queryType);
    QCOMPARE(hostnames->layoutDirection(), Qt::LeftToRight);
    QCOMPARE(hostsFile->layoutDirection(), Qt::LeftToRight);
    QCOMPARE(localIp->layoutDirection(), Qt::LeftToRight);
    QCOMPARE(queryType->layoutDirection(), Qt::LeftToRight);

}

QTEST_MAIN(TestTechnicalInputs)
#include "test_technicalinputs.moc"
