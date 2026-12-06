#include <QtTest/QtTest>

#include <QCheckBox>
#include <QComboBox>
#include <QCoreApplication>
#include <QDialogButtonBox>
#include <QGroupBox>
#include <QLineEdit>
#include <QSpinBox>
#include <QImage>
#include <QLabel>
#include <QListWidget>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollArea>
#include <QScrollBar>
#include <QSizePolicy>
#include <QSignalSpy>
#include <QStatusBar>
#include <QTableWidget>
#include <QSettings>
#include <QStringList>
#include <QFile>
#include <QDir>
#include <QProcess>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QTranslator>
#include <QXmlStreamWriter>

#include <array>
#include <tuple>
#include <utility>

#include "core/Config.h"
#include "ui/Theme.h"
#include "ui/Localization.h"
#include "ui/PoolDialog.h"
#include "ui/StatusMetricsWidget.h"
#include "ui/pages/OverviewPage.h"
#include "ui/pages/RulesPage.h"
#include "ui/pages/ServersPoolsPage.h"
#include "ui/pages/SettingsPage.h"
#include "ui/pages/SystemLogPage.h"

namespace {

template <typename T>
T* accessibleChild(QWidget& parent, const QString& name) {
    for (auto* child : parent.findChildren<T*>()) {
        if (child->accessibleName() == name) return child;
    }
    return nullptr;
}

QPushButton* button(QWidget& parent, const QString& text) {
    for (auto* child : parent.findChildren<QPushButton*>()) {
        if (child->text() == text) return child;
    }
    return nullptr;
}

class ApplicationLayoutDirectionGuard {
public:
    ApplicationLayoutDirectionGuard() : original_(QApplication::layoutDirection()) {}
    ~ApplicationLayoutDirectionGuard() { QApplication::setLayoutDirection(original_); }

    ApplicationLayoutDirectionGuard(const ApplicationLayoutDirectionGuard&) = delete;
    ApplicationLayoutDirectionGuard& operator=(const ApplicationLayoutDirectionGuard&) = delete;

private:
    Qt::LayoutDirection original_;
};

Config routingConfig() {
    Config config;
    UpstreamConfig upstream;
    upstream.name = "offline";
    upstream.type = "dot";
    upstream.address = "resolver.example";
    upstream.port = 8853;
    upstream.stamp = "opaque-stamp";
    upstream.bootstrapIps = {"192.0.2.1", "2001:db8::1"};
    upstream.sni = "tls.example";
    upstream.tlsVerify = false;
    upstream.proxy = "opaque-relay";
    config.upstreams = {upstream};
    PoolConfig pool;
    pool.name = "priority";
    pool.strategy = "failover";
    pool.servers = {"offline"};
    config.pools = {pool};
    RuleConfig rule;
    rule.name = "route";
    rule.hostnames = {"*.example", "*.invalid"};
    rule.pattern = "legacy.example";
    rule.target = "priority";
    rule.upstream = "offline";
    rule.localIp = "192.0.2.2";
    rule.interfaceGuid = "offline-interface";
    rule.queryType = "AAAA";
    rule.dnssecMode = "ignore";
    rule.hostsFile = "offline-hosts";
    config.rules = {rule, rule, rule};
    config.rules[1].name = "second";
    config.rules[2].name = "third";
    config.defaultTarget = "priority";
    config.defaultUpstream = "offline";
    return config;
}

auto upstreamFields(const UpstreamConfig& u) {
    return std::tie(u.name, u.type, u.address, u.stamp, u.port, u.bootstrapIps,
                    u.sni, u.tlsVerify, u.proxy);
}

auto ruleFields(const RuleConfig& r) {
    return std::tie(r.name, r.hostnames, r.pattern, r.action, r.blockMode, r.target,
                    r.upstream, r.localIp, r.interfaceGuid, r.queryType, r.dnssecMode, r.hostsFile);
}

enum class ValidatorFault {
    None,
    MissingInventoryMessage,
    ExtraCatalogMessage,
    DuplicateCatalogMessage,
    MissingCatalog,
    WrongPluralFormCount,
    PluralPlaceholderMismatch,
    EmptyPluralForm,
    NoPluralForms,
    UnfinishedPluralForm,
    UnfinishedTranslation,
    IncorrectLanguage,
    MisnestedMarkup,
};

constexpr std::array<std::pair<const char*, const char*>, 13> kValidatorLocales{{
    {"de", "de_DE"}, {"ar", "ar"}, {"fa", "fa"}, {"zh_CN", "zh_CN"},
    {"ko", "ko"}, {"ja", "ja"}, {"es", "es"}, {"ru", "ru"},
    {"hi", "hi"}, {"ms", "ms"}, {"hy", "hy"}, {"tr", "tr"}, {"fr", "fr_FR"},
}};
constexpr std::array<std::pair<const char*, int>, 13> kQtNumerusFormCounts{{
    {"de", 2}, {"ar", 6}, {"fa", 1}, {"zh_CN", 1}, {"ko", 1}, {"ja", 1},
    {"es", 2}, {"ru", 3}, {"hi", 2}, {"ms", 1}, {"hy", 2}, {"tr", 1}, {"fr", 2},
}};

int qtNumerusFormCount(const QString& locale) {
    for (const auto& [code, count] : kQtNumerusFormCounts) {
        if (locale == QString::fromLatin1(code)) return count;
    }
    return 0;
}

void writeTsMessage(QXmlStreamWriter& xml, const QString& source, bool numerus,
                    const QStringList& forms, bool includeTranslation,
                    bool unfinishedTranslation = false, bool unfinishedSecondForm = false) {
    xml.writeStartElement(QStringLiteral("message"));
    if (numerus) xml.writeAttribute(QStringLiteral("numerus"), QStringLiteral("yes"));
    xml.writeTextElement(QStringLiteral("source"), source);
    if (includeTranslation) {
        xml.writeStartElement(QStringLiteral("translation"));
        if (unfinishedTranslation) {
            xml.writeAttribute(QStringLiteral("type"), QStringLiteral("unfinished"));
        }
        if (numerus) {
            for (qsizetype index = 0; index < forms.size(); ++index) {
                xml.writeStartElement(QStringLiteral("numerusform"));
                if (unfinishedSecondForm && index == 1) {
                    xml.writeAttribute(QStringLiteral("type"), QStringLiteral("unfinished"));
                }
                xml.writeCharacters(forms.at(index));
                xml.writeEndElement();
            }
        } else if (!forms.isEmpty()) {
            xml.writeCharacters(forms.front());
        }
        xml.writeEndElement();
    }
    xml.writeEndElement();
}

bool writeValidatorFixtures(const QString& root, ValidatorFault fault) {
    const QString translationsDir = QDir(root).filePath(QStringLiteral("translations"));
    if (QDir(translationsDir).exists() && !QDir(translationsDir).removeRecursively()) return false;
    if (!QDir().mkpath(translationsDir)) return false;

    const auto writeFile = [&](const QString& path, const QString& language, bool inventory,
                               const QString& locale) {
        QFile file(path);
        if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate | QIODevice::Text)) return false;
        QXmlStreamWriter xml(&file);
        xml.setAutoFormatting(true);
        xml.writeStartDocument();
        xml.writeDTD(QStringLiteral("<!DOCTYPE TS>"));
        xml.writeStartElement(QStringLiteral("TS"));
        xml.writeAttribute(QStringLiteral("version"), QStringLiteral("2.1"));
        xml.writeAttribute(QStringLiteral("language"), language);
        xml.writeStartElement(QStringLiteral("context"));
        xml.writeTextElement(QStringLiteral("name"), QStringLiteral("ValidatorFixture"));

        writeTsMessage(xml, QStringLiteral("Configure server %1"), false,
                       {QStringLiteral("Configure server %1")}, !inventory);
        if (!inventory && fault == ValidatorFault::DuplicateCatalogMessage &&
            locale == QStringLiteral("de")) {
            writeTsMessage(xml, QStringLiteral("Configure server %1"), false,
                           {QStringLiteral("Configure server %1")}, true);
        }
        QString richTranslation = QStringLiteral("<b><i>Secure DNS</i></b>");
        if (fault == ValidatorFault::MisnestedMarkup && locale == QStringLiteral("de")) {
            richTranslation = QStringLiteral("<b><i>Secure DNS</b></i>");
        }
        writeTsMessage(xml, QStringLiteral("<b><i>Secure DNS</i></b>"), false,
                       {richTranslation}, !inventory);

        QStringList pluralForms;
        const int requiredPluralForms = qtNumerusFormCount(locale);
        for (int index = 0; index < requiredPluralForms; ++index) {
            pluralForms << (index == 0 ? QStringLiteral("%n DNS record")
                                       : QStringLiteral("%n DNS records"));
        }
        if (fault == ValidatorFault::WrongPluralFormCount && locale == QStringLiteral("de")) {
            pluralForms.removeLast();
        } else if (fault == ValidatorFault::PluralPlaceholderMismatch && locale == QStringLiteral("de")) {
            pluralForms[1] = QStringLiteral("DNS records");
        } else if (fault == ValidatorFault::EmptyPluralForm && locale == QStringLiteral("de")) {
            pluralForms[1].clear();
        } else if (fault == ValidatorFault::NoPluralForms && locale == QStringLiteral("de")) {
            pluralForms.clear();
        }
        writeTsMessage(xml, QStringLiteral("%n DNS record(s)"), true, pluralForms, !inventory,
                       fault == ValidatorFault::UnfinishedTranslation && locale == QStringLiteral("de"),
                       fault == ValidatorFault::UnfinishedPluralForm && locale == QStringLiteral("de"));

        if (inventory || fault != ValidatorFault::MissingInventoryMessage) {
            writeTsMessage(xml, QStringLiteral("Inventory-only message"), false,
                           {QStringLiteral("Inventory-only translation")}, !inventory);
        }
        if (!inventory && fault == ValidatorFault::ExtraCatalogMessage && locale == QStringLiteral("de")) {
            writeTsMessage(xml, QStringLiteral("Unexpected catalog message"), false,
                           {QStringLiteral("Unexpected catalog translation")}, true);
        }

        xml.writeEndElement(); // context
        xml.writeEndElement(); // TS
        xml.writeEndDocument();
        return !xml.hasError();
    };

    if (!writeFile(QDir(root).filePath(QStringLiteral("source-inventory.ts")),
                   QStringLiteral("en_US"), true, QString())) {
        return false;
    }
    for (const auto& [locale, expectedLanguage] : kValidatorLocales) {
        if (fault == ValidatorFault::MissingCatalog && QString::fromLatin1(locale) == QStringLiteral("fr")) {
            continue;
        }
        QString language = QString::fromLatin1(expectedLanguage);
        if (fault == ValidatorFault::IncorrectLanguage && QString::fromLatin1(locale) == QStringLiteral("de")) {
            language = QStringLiteral("de");
        }
        const QString path = QDir(translationsDir).filePath(
            QStringLiteral("9ns_%1.ts").arg(QString::fromLatin1(locale)));
        if (!writeFile(path, language, false, QString::fromLatin1(locale))) return false;
    }
    return true;
}

struct ValidatorRun {
    bool started = false;
    bool finished = false;
    int exitCode = -1;
    QString output;
};

ValidatorRun runTranslationValidator(const QString& python, const QString& sourceRoot,
                                     const QString& fixtureRoot) {
    ValidatorRun result;
    QProcess process;
    const QString script = QDir(sourceRoot).filePath(QStringLiteral("scripts/validate_translations.py"));
    const QString inventory = QDir(fixtureRoot).filePath(QStringLiteral("source-inventory.ts"));
    const QString translations = QDir(fixtureRoot).filePath(QStringLiteral("translations"));
    process.start(python, {script, QStringLiteral("--source-inventory"), inventory,
                           QStringLiteral("--translations-dir"), translations});
    result.started = process.waitForStarted(5000);
    if (result.started) {
        result.finished = process.waitForFinished(30000);
        result.output = QString::fromLocal8Bit(process.readAllStandardOutput()) +
                        QString::fromLocal8Bit(process.readAllStandardError());
        if (result.finished && process.exitStatus() == QProcess::NormalExit) {
            result.exitCode = process.exitCode();
        }
    }
    return result;
}

} // namespace

class TestSettingsPages : public QObject {
    Q_OBJECT

private slots:
    void pagesRenderAtSmallSizesAndSettingsScroll();
    void settingsRoundTripPreservesRouting();
    void proxySettingsExplainRolesAndUseTypeSpecificDefaultPorts();
    void languageSelectorPersistsAndCatalogsLoad();
    void languageDirectionSupportsRtlAndLtr();
    void qtNumerusCatalogSelectsSingularAndPluralForms();
    void translationValidatorRejectsCatalogEdgeCases();
    void settingsActionsAreIndependentSignals();
    void rulesSelectionAndMoveSignals();
    void poolMoveButtonsTrackSelectionBoundaries();
    void poolMemberPickerSupportsSearchAndBulkSelection();
    void footerMetricsAdaptToNarrowWidths();
    void defaultTargetPopulationIsSilent();
    void serverAndPoolSelectionActions();
    void overviewLatencyTransitions();
    void systemLogAppendAndClear();
};

void TestSettingsPages::pagesRenderAtSmallSizesAndSettingsScroll() {
    OverviewPage overview;
    SettingsPage settings;
    RulesPage rules;
    ServersPoolsPage servers;
    SystemLogPage log;
    const Config config = routingConfig();
    overview.setMetrics(123, 7, 2.5, 42.5);
    overview.setUpstreamCount(1);
    overview.setUpstreamRow(0, "offline", "dot", "resolver.example");
    settings.setValues(config);
    rules.setRules(config.rules);
    servers.setUpstreams(config.upstreams);
    servers.setPools(config.pools);
    log.appendLine(QStringLiteral("Offline diagnostics"));

    for (QWidget* page : {static_cast<QWidget*>(&overview), static_cast<QWidget*>(&settings),
                          static_cast<QWidget*>(&rules), static_cast<QWidget*>(&servers),
                          static_cast<QWidget*>(&log)}) {
        for (const QSize size : {QSize(480, 320), QSize(640, 480)}) {
            page->resize(size);
            page->show();
            QCoreApplication::processEvents();
            QImage image(page->size(), QImage::Format_ARGB32_Premultiplied);
            image.fill(Qt::transparent);
            const QImage blank = image.copy();
            page->render(&image);
            QVERIFY(!image.isNull());
            QVERIFY(image != blank);
            page->hide();
        }
    }

    auto* scroll = settings.findChild<QScrollArea*>();
    QVERIFY(scroll);
    QVERIFY(scroll->widgetResizable());
    QVERIFY(scroll->widget());
    settings.resize(480, 240);
    settings.show();
    QCoreApplication::processEvents();
    QVERIFY(scroll->verticalScrollBar()->maximum() > 0);
    scroll->verticalScrollBar()->setValue(scroll->verticalScrollBar()->maximum());
    QCOMPARE(scroll->verticalScrollBar()->value(), scroll->verticalScrollBar()->maximum());
}

void TestSettingsPages::settingsRoundTripPreservesRouting() {
    SettingsPage page;
    QSignalSpy save(&page, &SettingsPage::saveRequested);
    QVERIFY(save.isValid());
    const Config original = routingConfig();
    const std::string levels[] = {"error", "info", "debug"};
    for (int i = 0; i < 3; ++i) {
        Config input;
        input.listenPort = i == 0 ? 1 : (i == 1 ? 5353 : 65535);
        input.cacheEntries = i == 0 ? 0 : (i == 1 ? 12345 : 1000000);
        input.minTtl = i == 0 ? 0 : 17;
        input.maxTtl = i == 0 ? 0 : 86400;
        input.negativeTtl = i == 0 ? 0 : 123;
        input.systemDns = i != 0;
        input.ipv6Loopback = i == 0;
        input.preventDnsLeaks = i != 0;
        input.dnssecValidation = i == 0;
        input.autostart = i != 0;
        input.closeToTray = i == 0;
        input.forwardProxy.enabled = i != 0;
        input.forwardProxy.port = i == 0 ? 1 : (i == 1 ? 1080 : 65535);
        input.forwardProxy.username = i == 0 ? "" : " local user ";
        input.forwardProxy.password = i == 0 ? "" : " secret password ";
        input.forwardProxy.maxClients = i == 0 ? 1 : (i == 1 ? 128 : 1024);
        input.forwardProxy.idleTimeoutSeconds = i == 0 ? 5 : (i == 1 ? 120 : 3600);
        input.forwardProxy.allowPlainHttp = i != 0;
        input.upstreamProxy.enabled = i != 0;
        input.upstreamProxy.type = i == 2 ? "http" : "socks5";
        input.upstreamProxy.address = i == 0 ? "" : "proxy.corp.example";
        input.upstreamProxy.port = i == 0 ? 0 : (i == 1 ? 1080 : 8080);
        input.upstreamProxy.username = i == 0 ? "" : "user";
        input.upstreamProxy.password = i == 0 ? "" : "pass";
        input.logLevel = levels[i];
        input.logFile = i == 0 ? "" : "offline-log.txt";
        page.setValues(input);
        Config output = original;
        page.applyTo(output);
        QCOMPARE(output.listenPort, input.listenPort);
        QCOMPARE(output.cacheEntries, input.cacheEntries);
        QCOMPARE(output.minTtl, input.minTtl);
        QCOMPARE(output.maxTtl, input.maxTtl);
        QCOMPARE(output.negativeTtl, input.negativeTtl);
        QCOMPARE(output.systemDns, input.systemDns);
        QCOMPARE(output.ipv6Loopback, input.ipv6Loopback);
        QCOMPARE(output.preventDnsLeaks, input.preventDnsLeaks);
        QCOMPARE(output.dnssecValidation, input.dnssecValidation);
        QCOMPARE(output.autostart, input.autostart);
        QCOMPARE(output.closeToTray, input.closeToTray);
        QCOMPARE(output.forwardProxy.enabled, input.forwardProxy.enabled);
        QCOMPARE(output.forwardProxy.port, input.forwardProxy.port);
        QCOMPARE(output.forwardProxy.username, input.forwardProxy.username);
        QCOMPARE(output.forwardProxy.password, input.forwardProxy.password);
        QCOMPARE(output.forwardProxy.maxClients, input.forwardProxy.maxClients);
        QCOMPARE(output.forwardProxy.idleTimeoutSeconds, input.forwardProxy.idleTimeoutSeconds);
        QCOMPARE(output.forwardProxy.allowPlainHttp, input.forwardProxy.allowPlainHttp);
        // An empty upstream address with port 0 means "not configured": the page substitutes the
        // default port, so only compare the port when the input had one.
        QCOMPARE(output.upstreamProxy.enabled, input.upstreamProxy.enabled);
        QCOMPARE(output.upstreamProxy.type, input.upstreamProxy.type);
        QCOMPARE(output.upstreamProxy.address, input.upstreamProxy.address);
        if (input.upstreamProxy.port != 0) QCOMPARE(output.upstreamProxy.port, input.upstreamProxy.port);
        QCOMPARE(output.upstreamProxy.username, input.upstreamProxy.username);
        QCOMPARE(output.upstreamProxy.password, input.upstreamProxy.password);
        auto* upstreamEnabled = page.findChild<QCheckBox*>("upstreamProxyEnabled");
        auto* upstreamType = page.findChild<QComboBox*>("upstreamProxyType");
        auto* upstreamAddress = page.findChild<QLineEdit*>("upstreamProxyAddress");
        auto* upstreamPort = page.findChild<QSpinBox*>("upstreamProxyPort");
        auto* upstreamUser = page.findChild<QLineEdit*>("upstreamProxyUsername");
        auto* upstreamPass = page.findChild<QLineEdit*>("upstreamProxyPassword");
        auto* maxClients = page.findChild<QSpinBox*>("forwardProxyMaxClients");
        auto* idle = page.findChild<QSpinBox*>("forwardProxyIdleTimeout");
        auto* plainHttp = page.findChild<QCheckBox*>("forwardProxyAllowPlainHttp");
        QVERIFY(upstreamEnabled && upstreamType && upstreamAddress && upstreamPort &&
                upstreamUser && upstreamPass && maxClients && idle && plainHttp);
        QCOMPARE(upstreamPass->echoMode(), QLineEdit::Password);
        QCOMPARE(upstreamAddress->isEnabled(), input.upstreamProxy.enabled);
        QCOMPARE(upstreamPort->isEnabled(), input.upstreamProxy.enabled);
        QCOMPARE(plainHttp->isEnabled(), input.forwardProxy.enabled);
        QCOMPARE(maxClients->isEnabled(), input.forwardProxy.enabled);
        QCOMPARE(idle->isEnabled(), input.forwardProxy.enabled);
        auto* enabled = page.findChild<QCheckBox*>("forwardProxyEnabled");
        auto* port = page.findChild<QSpinBox*>("forwardProxyPort");
        auto* username = page.findChild<QLineEdit*>("forwardProxyUsername");
        auto* password = page.findChild<QLineEdit*>("forwardProxyPassword");
        QVERIFY(enabled && port && username && password);
        QCOMPARE(password->echoMode(), QLineEdit::Password);
        QCOMPARE(port->isEnabled(), input.forwardProxy.enabled);
        QCOMPARE(username->isEnabled(), input.forwardProxy.enabled);
        QCOMPARE(password->isEnabled(), input.forwardProxy.enabled);
        enabled->setChecked(!input.forwardProxy.enabled);
        QCOMPARE(port->isEnabled(), !input.forwardProxy.enabled);
        QCOMPARE(username->isEnabled(), !input.forwardProxy.enabled);
        QCOMPARE(password->isEnabled(), !input.forwardProxy.enabled);
        QCOMPARE(output.logLevel, input.logLevel);
        QCOMPARE(output.logFile, input.logFile);
        QCOMPARE(output.defaultTarget, original.defaultTarget);
        QCOMPARE(output.defaultUpstream, original.defaultUpstream);
        QCOMPARE(output.upstreams.size(), original.upstreams.size());
        for (size_t row = 0; row < output.upstreams.size(); ++row)
            QVERIFY(upstreamFields(output.upstreams[row]) == upstreamFields(original.upstreams[row]));
        QCOMPARE(output.pools.size(), original.pools.size());
        for (size_t row = 0; row < output.pools.size(); ++row) {
            QCOMPARE(output.pools[row].name, original.pools[row].name);
            QCOMPARE(output.pools[row].strategy, original.pools[row].strategy);
            QCOMPARE(output.pools[row].servers, original.pools[row].servers);
        }
        QCOMPARE(output.rules.size(), original.rules.size());
        for (size_t row = 0; row < output.rules.size(); ++row)
            QVERIFY(ruleFields(output.rules[row]) == ruleFields(original.rules[row]));
    }
    QCOMPARE(save.count(), 0);
}

void TestSettingsPages::proxySettingsExplainRolesAndUseTypeSpecificDefaultPorts() {
    SettingsPage page;
    Config config;
    config.upstreamProxy.type = "socks5";
    config.upstreamProxy.port = 0;  
    page.setValues(config);

    auto* type = page.findChild<QComboBox*>("upstreamProxyType");
    auto* port = page.findChild<QSpinBox*>("upstreamProxyPort");
    auto* inboundInfo = page.findChild<QLabel*>("forwardProxyInfo");
    auto* outboundInfo = page.findChild<QLabel*>("upstreamProxyInfo");
    QVERIFY(type && port && inboundInfo && outboundInfo);

    QCOMPARE(port->value(), 1080);
    QVERIFY(inboundInfo->text().contains("UDP ASSOCIATE"));
    QVERIFY(inboundInfo->text().contains("SOCKS5h"));
    QVERIFY(inboundInfo->text().contains("SOCKS4/4a"));
    QVERIFY(inboundInfo->text().contains("not encrypted"));
    QVERIFY(inboundInfo->text().contains("unspecified destinations"));
    QVERIFY(outboundInfo->text().contains("DoH"));
    QVERIFY(outboundInfo->text().contains(QStringLiteral("plain DNS"), Qt::CaseInsensitive));
    QVERIFY(outboundInfo->text().contains("DNSCrypt"));
    QVERIFY(outboundInfo->text().contains("Queries fail"));

    type->setCurrentText(QStringLiteral("http"));
    QCOMPARE(port->value(), 8080);
    QVERIFY(outboundInfo->text().contains("HTTP proxy"));
    QVERIFY(outboundInfo->text().contains("DoQ and DNSCrypt are unsupported"));

    port->setValue(3128);
    type->setCurrentText(QStringLiteral("socks5"));
    QCOMPARE(port->value(), 3128);  // Preserve a user-entered non-default port.
    QVERIFY(outboundInfo->text().contains("SOCKS5"));
}

void TestSettingsPages::languageSelectorPersistsAndCatalogsLoad() {
    QTemporaryDir settingsDir;
    QVERIFY(settingsDir.isValid());
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settingsDir.path());
    QVERIFY(Localization::setPreferredLanguage(QStringLiteral("en")));

    SettingsPage page;
    auto* selector = page.findChild<QComboBox*>("languageSelector");
    QVERIFY(selector);
    QCOMPARE(selector->count(), 14);
    QCOMPARE(selector->currentData().toString(), QStringLiteral("en"));

    const QStringList expectedCodes = {
        QStringLiteral("de"), QStringLiteral("ar"), QStringLiteral("fa"), QStringLiteral("zh_CN"),
        QStringLiteral("ko"), QStringLiteral("ja"), QStringLiteral("es"), QStringLiteral("ru"),
        QStringLiteral("hi"), QStringLiteral("ms"), QStringLiteral("hy"), QStringLiteral("tr"),
        QStringLiteral("fr")};
    for (const QString& code : expectedCodes) {
        QTranslator translator;
        QVERIFY2(Localization::loadTranslator(code, translator), qPrintable(code));
        const QString translatedLabel = translator.translate("SettingsPage", "Language");
        QVERIFY2(!translatedLabel.isEmpty(), qPrintable(code));
        QVERIFY2(translatedLabel != QStringLiteral("Language"), qPrintable(code));
        QVERIFY(QCoreApplication::installTranslator(&translator));
        QCOMPARE(QCoreApplication::translate("SettingsPage", "Language"), translatedLabel);
        QVERIFY(QCoreApplication::removeTranslator(&translator));
    }

    QTranslator englishTranslator;
    QVERIFY(Localization::loadTranslator(QStringLiteral("en"), englishTranslator));
    QVERIFY(englishTranslator.translate("SettingsPage", "Language").isEmpty());
    QCOMPARE(QCoreApplication::translate("SettingsPage", "Language"), QStringLiteral("Language"));

    const int arabicIndex = selector->findData(QStringLiteral("ar"));
    QVERIFY(arabicIndex >= 0);
    selector->setCurrentIndex(arabicIndex);
    QCOMPARE(Localization::preferredLanguage(), QStringLiteral("ar"));
    auto* restartInfo = page.findChild<QLabel*>("languageRestartInfo");
    QVERIFY(restartInfo);
    QVERIFY(restartInfo->text().contains(QStringLiteral("Restart")));
    SettingsPage reopened;
    auto* reopenedSelector = reopened.findChild<QComboBox*>("languageSelector");
    QVERIFY(reopenedSelector);
    QCOMPARE(reopenedSelector->currentData().toString(), QStringLiteral("ar"));
    QVERIFY(!Localization::setPreferredLanguage(QStringLiteral("unsupported")));
    QSettings settings(QStringLiteral("9NS"), QStringLiteral("9NS"));
    settings.setValue(QStringLiteral("ui/language"), QStringLiteral("unsupported"));
    settings.sync();
    QCOMPARE(Localization::preferredLanguage(), QStringLiteral("en"));
    QVERIFY(Localization::setPreferredLanguage(QStringLiteral("en")));
}

void TestSettingsPages::languageDirectionSupportsRtlAndLtr() {
    const ApplicationLayoutDirectionGuard restoreDirection;
    for (const QString& code : {QStringLiteral("ar"), QStringLiteral("fa")}) {
        QCOMPARE(Localization::layoutDirection(code), Qt::RightToLeft);
        QApplication::setLayoutDirection(Localization::layoutDirection(code));
        SettingsPage page;
        QCOMPARE(page.layoutDirection(), Qt::RightToLeft);
        auto* address = page.findChild<QLineEdit*>("upstreamProxyAddress");
        QVERIFY(address);
        QCOMPARE(address->layoutDirection(), Qt::LeftToRight);
    }
    for (const QString& code : {QStringLiteral("en"), QStringLiteral("de"), QStringLiteral("zh_CN")}) {
        QCOMPARE(Localization::layoutDirection(code), Qt::LeftToRight);
    }
}

void TestSettingsPages::qtNumerusCatalogSelectsSingularAndPluralForms() {
    QTranslator translator;
    QVERIFY2(translator.load(QStringLiteral(":/i18n/qt_numerus_fr.qm")),
             "The synthetic French numerus catalog must be embedded in the test executable.");
    QVERIFY(QCoreApplication::installTranslator(&translator));
    const QString singular = QCoreApplication::translate(
        "NumerusFixture", "%n DNS record(s)", nullptr, 1);
    const QString plural = QCoreApplication::translate(
        "NumerusFixture", "%n DNS record(s)", nullptr, 2);
    QVERIFY(QCoreApplication::removeTranslator(&translator));
    QCOMPARE(singular, QStringLiteral("1 enregistrement DNS"));
    QCOMPARE(plural, QStringLiteral("2 enregistrements DNS"));
}

void TestSettingsPages::translationValidatorRejectsCatalogEdgeCases() {
    QString python = QStandardPaths::findExecutable(QStringLiteral("python3"));
    if (python.isEmpty()) python = QStandardPaths::findExecutable(QStringLiteral("python"));
    if (python.isEmpty()) QSKIP("Python is required to run translation-validator regression tests.");

    QTemporaryDir fixtureDir;
    QVERIFY(fixtureDir.isValid());
    const QString sourceRoot = QString::fromUtf8(NS9_SOURCE_DIR);
    const auto run = [&](ValidatorFault fault) {
        ValidatorRun result;
        if (!writeValidatorFixtures(fixtureDir.path(), fault)) return result;
        return runTranslationValidator(python, sourceRoot, fixtureDir.path());
    };
    const auto expectError = [&](ValidatorFault fault, const QString& expected) {
        const ValidatorRun result = run(fault);
        if (!result.started || !result.finished || result.exitCode == 0 ||
            !result.output.contains(expected)) {
            qWarning().noquote() << "Validator regression failed for" << expected << ":" << result.output;
            return false;
        }
        return true;
    };

    const ValidatorRun valid = run(ValidatorFault::None);
    QVERIFY(valid.started && valid.finished);
    QCOMPARE(valid.exitCode, 0);
    QVERIFY(valid.output.contains(QStringLiteral("Validated 13 catalogs against 4 extracted source messages.")));

    QVERIFY(expectError(ValidatorFault::MissingInventoryMessage,
                        QStringLiteral("missing source message")));
    QVERIFY(expectError(ValidatorFault::ExtraCatalogMessage,
                        QStringLiteral("source message not in inventory")));
    QVERIFY(expectError(ValidatorFault::DuplicateCatalogMessage,
                        QStringLiteral("duplicate active source message")));
    QVERIFY(expectError(ValidatorFault::MissingCatalog,
                        QStringLiteral("missing catalog: 9ns_fr.ts")));
    QVERIFY(expectError(ValidatorFault::WrongPluralFormCount,
                        QStringLiteral("expected 2 <numerusform> forms, got 1")));
    QVERIFY(expectError(ValidatorFault::PluralPlaceholderMismatch,
                        QStringLiteral("placeholder mismatch for ValidatorFixture / '%n DNS record(s)' (numerus), plural form 2")));
    QVERIFY(expectError(ValidatorFault::EmptyPluralForm,
                        QStringLiteral("empty translation for ValidatorFixture / '%n DNS record(s)' (numerus), plural form 2")));
    QVERIFY(expectError(ValidatorFault::NoPluralForms,
                        QStringLiteral("no <numerusform> forms")));
    QVERIFY(expectError(ValidatorFault::UnfinishedPluralForm,
                        QStringLiteral("unfinished numerus form 2")));
    QVERIFY(expectError(ValidatorFault::UnfinishedTranslation,
                        QStringLiteral("unfinished translation for ValidatorFixture / '%n DNS record(s)'")));
    QVERIFY(expectError(ValidatorFault::IncorrectLanguage,
                        QStringLiteral("expected TS language 'de_DE', got 'de'")));
    QVERIFY(expectError(ValidatorFault::MisnestedMarkup,
                        QStringLiteral("malformed rich text for ValidatorFixture / '<b><i>Secure DNS</i></b>'")));
}

void TestSettingsPages::settingsActionsAreIndependentSignals() {
    SettingsPage page;
    QSignalSpy save(&page, &SettingsPage::saveRequested);
    QSignalSpy reload(&page, &SettingsPage::reloadRequested);
    QSignalSpy install(&page, &SettingsPage::installServiceRequested);
    QSignalSpy uninstall(&page, &SettingsPage::uninstallServiceRequested);
    QSignalSpy start(&page, &SettingsPage::startServiceRequested);
    QSignalSpy stop(&page, &SettingsPage::stopServiceRequested);
    QSignalSpy enableAutostart(&page, &SettingsPage::enableServiceAutostartRequested);
    QSignalSpy disableAutostart(&page, &SettingsPage::disableServiceAutostartRequested);
    QSignalSpy refreshService(&page, &SettingsPage::refreshServiceStatusRequested);
    QSignalSpy folder(&page, &SettingsPage::openDataFolderRequested);
    QVERIFY(save.isValid() && reload.isValid() && install.isValid() && uninstall.isValid() &&
            start.isValid() && stop.isValid() && enableAutostart.isValid() &&
            disableAutostart.isValid() && refreshService.isValid() && folder.isValid());
    auto* installButton = button(page, "Install Windows Service");
    auto* uninstallButton = button(page, "Uninstall Windows Service");
    auto* startButton = button(page, "Start Service");
    auto* stopButton = button(page, "Stop Service");
    auto* enableButton = button(page, "Enable Automatic Start");
    auto* disableButton = button(page, "Disable Automatic Start");
    auto* refreshButton = button(page, "Refresh");
    auto* saveButton = button(page, "Save Changes");
    auto* reloadButton = button(page, "Reload from Disk");
    auto* folderButton = button(page, "Open Data Folder");
    QVERIFY(installButton && uninstallButton && startButton && stopButton && enableButton &&
            disableButton && refreshButton && saveButton && reloadButton && folderButton);
    installButton->click();
    QCOMPARE(install.count(), 1);
    QCOMPARE(uninstall.count(), 0);
    QCOMPARE(save.count(), 0);
    uninstallButton->click();
    QCOMPARE(uninstall.count(), 1);
    QCOMPARE(install.count(), 1);
    QCOMPARE(save.count(), 0);
    startButton->click();
    stopButton->click();
    enableButton->click();
    disableButton->click();
    refreshButton->click();
    QCOMPARE(start.count(), 1);
    QCOMPARE(stop.count(), 1);
    QCOMPARE(enableAutostart.count(), 1);
    QCOMPARE(disableAutostart.count(), 1);
    QCOMPARE(refreshService.count(), 1);
    auto* status = page.findChild<QLabel*>("windowsServiceStatus");
    QVERIFY(status);
    page.setServiceStatus(QStringLiteral("Windows service: Running — Automatic start"));
    QCOMPARE(status->text(), QStringLiteral("Windows service: Running — Automatic start"));
    reloadButton->click();
    folderButton->click();
    QCOMPARE(reload.count(), 1);
    QCOMPARE(folder.count(), 1);
    QCOMPARE(save.count(), 0);
    saveButton->click();
    QCOMPARE(save.count(), 1);
    QCOMPARE(install.count(), 1);
    QCOMPARE(uninstall.count(), 1);
}

void TestSettingsPages::rulesSelectionAndMoveSignals() {
    RulesPage page;
    auto* edit = button(page, QString::fromUtf8("Edit…"));
    auto* remove = button(page, "Delete");
    auto* up = button(page, "Move Up");
    auto* down = button(page, "Move Down");
    QVERIFY(edit && remove && up && down);
    QVERIFY(!edit->isEnabled() && !remove->isEnabled() && !up->isEnabled() && !down->isEnabled());
    auto rules = routingConfig().rules;
    rules[0].action = "block";
    rules[0].blockMode = "nxdomain";
    rules[0].hostnames = {"*.example", "long.example.test"};
    page.setRules(rules);
    auto* ruleTable = accessibleChild<QTableWidget>(page, "Rule list (first match wins)");
    QVERIFY(ruleTable);
    QCOMPARE(ruleTable->item(0, 2)->text(),
             QCoreApplication::translate("RuleDialog", "Block Query"));
    QCOMPARE(ruleTable->item(0, 3)->text(),
             QCoreApplication::translate("RuleDialog", "NXDOMAIN (Domain not found)"));
    const auto tooltipWithHostsFile = QStringLiteral("*.example\nlong.example.test\n") +
                                      QCoreApplication::translate("RulesPage", "[Hosts File]");
    QCOMPARE(ruleTable->item(0, 1)->toolTip(), tooltipWithHostsFile);
    QCOMPARE(page.selectedRow(), -1);
    QVERIFY(!edit->isEnabled() && !remove->isEnabled());
    QSignalSpy moves(&page, &RulesPage::moveRequested);
    QSignalSpy edits(&page, &RulesPage::editRequested);
    QSignalSpy deletes(&page, &RulesPage::deleteRequested);
    QVERIFY(moves.isValid() && edits.isValid() && deletes.isValid());
    page.selectRow(0);
    QVERIFY(edit->isEnabled() && remove->isEnabled());
    QVERIFY(!up->isEnabled() && down->isEnabled());
    up->click();
    QCOMPARE(moves.count(), 0);
    page.selectRow(1);
    QVERIFY(up->isEnabled() && down->isEnabled());
    up->click();
    down->click();
    QCOMPARE(moves.count(), 2);
    QCOMPARE(moves.at(0).at(0).toInt(), 1);
    QCOMPARE(moves.at(0).at(1).toInt(), -1);
    QCOMPARE(moves.at(1).at(0).toInt(), 1);
    QCOMPARE(moves.at(1).at(1).toInt(), 1);
    QCOMPARE(page.selectedRow(), 1);
    page.selectRow(2);
    QVERIFY(up->isEnabled() && !down->isEnabled());
    edit->click();
    remove->click();
    QCOMPARE(edits.count(), 1);
    QCOMPARE(edits.at(0).at(0).toInt(), 2);
    QCOMPARE(deletes.count(), 1);
    QCOMPARE(deletes.at(0).at(0).toInt(), 2);
    page.setRules({});
    QCOMPARE(page.selectedRow(), -1);
    QVERIFY(!edit->isEnabled() && !remove->isEnabled() && !up->isEnabled() && !down->isEnabled());
}

void TestSettingsPages::poolMoveButtonsTrackSelectionBoundaries() {
    PoolConfig pool;
    pool.name = "priority";
    pool.strategy = "failover";
    pool.servers = {"first", "second", "third"};
    std::vector<UpstreamConfig> upstreams(3);
    upstreams[0].name = "first";
    upstreams[1].name = "second";
    upstreams[2].name = "third";

    PoolDialog dialog(pool, upstreams);
    auto* list = dialog.findChild<QListWidget*>(QStringLiteral("poolServerList"));
    auto* moveUp = dialog.findChild<QPushButton*>(QStringLiteral("poolMoveUp"));
    auto* moveDown = dialog.findChild<QPushButton*>(QStringLiteral("poolMoveDown"));
    QVERIFY(list && moveUp && moveDown);
    QVERIFY(!moveUp->isEnabled() && !moveDown->isEnabled());

    list->setCurrentRow(0);
    QVERIFY(!moveUp->isEnabled() && moveDown->isEnabled());
    moveDown->click();
    QCOMPARE(list->currentRow(), 1);
    QVERIFY(moveUp->isEnabled() && moveDown->isEnabled());

    moveDown->click();
    QCOMPARE(list->currentRow(), 2);
    QVERIFY(moveUp->isEnabled() && !moveDown->isEnabled());
    moveUp->click();
    QCOMPARE(list->currentRow(), 1);
    QVERIFY(moveUp->isEnabled() && moveDown->isEnabled());
}

void TestSettingsPages::poolMemberPickerSupportsSearchAndBulkSelection() {
    PoolConfig pool;
    pool.name = "searchable";
    std::vector<UpstreamConfig> upstreams(3);
    upstreams[0].name = "alpha";
    upstreams[0].type = "doh";
    upstreams[1].name = "beta";
    upstreams[1].type = "dot";
    upstreams[2].name = "gamma";
    upstreams[2].type = "dnscrypt";

    PoolDialog dialog(pool, upstreams);
    auto* list = dialog.findChild<QListWidget*>(QStringLiteral("poolServerList"));
    auto* search = dialog.findChild<QLineEdit*>(QStringLiteral("poolServerSearch"));
    auto* selectAll = dialog.findChild<QPushButton*>(QStringLiteral("poolSelectAllServers"));
    auto* clearSelection = dialog.findChild<QPushButton*>(QStringLiteral("poolClearServerSelection"));
    auto* summary = dialog.findChild<QLabel*>(QStringLiteral("poolSelectionSummary"));
    QVERIFY(list && search && selectAll && clearSelection && summary);
    QCOMPARE(summary->text(), QStringLiteral("0 of 3 servers selected"));

    selectAll->click();
    QCOMPARE(list->item(0)->checkState(), Qt::Checked);
    QCOMPARE(list->item(1)->checkState(), Qt::Checked);
    QCOMPARE(list->item(2)->checkState(), Qt::Checked);
    QCOMPARE(summary->text(), QStringLiteral("3 of 3 servers selected"));

    search->setText(QStringLiteral("DNSCRYPT"));
    QVERIFY(list->item(0)->isHidden());
    QVERIFY(list->item(1)->isHidden());
    QVERIFY(!list->item(2)->isHidden());
    search->setText(QStringLiteral("beta"));
    QVERIFY(list->item(0)->isHidden());
    QVERIFY(!list->item(1)->isHidden());
    QVERIFY(list->item(2)->isHidden());

    clearSelection->click();
    QCOMPARE(list->item(1)->checkState(), Qt::Unchecked);
    QCOMPARE(summary->text(), QStringLiteral("0 of 3 servers selected"));
    list->item(1)->setCheckState(Qt::Checked);
    QCOMPARE(summary->text(), QStringLiteral("1 of 3 servers selected"));

    auto* buttons = dialog.findChild<QDialogButtonBox*>();
    QVERIFY(buttons && buttons->button(QDialogButtonBox::Save));
    buttons->button(QDialogButtonBox::Save)->click();
    QCOMPARE(dialog.result(), static_cast<int>(QDialog::Accepted));
    QCOMPARE(pool.servers, (std::vector<std::string>{"beta"}));
}

void TestSettingsPages::footerMetricsAdaptToNarrowWidths() {
    QStatusBar statusBar;
    StatusMetricsWidget metrics(&statusBar);
    metrics.setMetrics(1234, 17, 5, 82.5);
    QCOMPARE(metrics.sizePolicy().horizontalPolicy(), QSizePolicy::Preferred);
    statusBar.addPermanentWidget(&metrics);
    statusBar.resize(900, 28);
    statusBar.show();

    QTRY_VERIFY(!metrics.isCompact());
    QVERIFY(metrics.width() > 0);
    QCOMPARE(metrics.displayText(),
             QStringLiteral("Queries: 1234   Blocked: 17   QPS: 5   Cache hit: 82.5%"));
    QCOMPARE(metrics.toolTip(), metrics.displayText());

    statusBar.resize(320, 28);
    QTRY_VERIFY(metrics.isCompact());
    QVERIFY(metrics.width() > 0);
    QCOMPARE(metrics.displayText(), QStringLiteral("Q 1234   B 17   5/s   C 82.5%"));
    QCOMPARE(metrics.accessibleDescription(),
             QStringLiteral("Queries: 1234   Blocked: 17   QPS: 5   Cache hit: 82.5%"));

    metrics.setMetrics(1235, 18, 6, 83.5);
    QCOMPARE(metrics.displayText(), QStringLiteral("Q 1235   B 18   6/s   C 83.5%"));
    QCOMPARE(metrics.toolTip(), QStringLiteral("Queries: 1235   Blocked: 18   QPS: 6   Cache hit: 83.5%"));
}

void TestSettingsPages::defaultTargetPopulationIsSilent() {
    ServersPoolsPage page;
    auto* combo = accessibleChild<QComboBox>(page, "Default upstream or pool");
    QVERIFY(combo);
    QSignalSpy changed(&page, &ServersPoolsPage::defaultTargetChanged);
    QVERIFY(changed.isValid());
    const QList<QPair<QString, QString>> targets = {
        {"Server: Offline", "offline"}, {"Pool: Priority", "priority"}};
    page.setDefaultTargets(targets, "priority");
    QCOMPARE(combo->count(), 2);
    QCOMPARE(page.defaultTarget(), std::string("priority"));
    QCOMPARE(changed.count(), 0);
    page.setDefaultTargets(targets, "offline");
    QCOMPARE(page.defaultTarget(), std::string("offline"));
    QCOMPARE(changed.count(), 0);
    page.show();
    combo->setFocus();
    QTest::keyClick(combo, Qt::Key_Down);
    QCOMPARE(changed.count(), 1);
    QCOMPARE(changed.at(0).at(0).toString(), QStringLiteral("priority"));
    QCOMPARE(page.defaultTarget(), std::string("priority"));
    page.setDefaultTargets({}, "");
    QCOMPARE(combo->count(), 0);
    QVERIFY(page.defaultTarget().empty());
    QCOMPARE(changed.count(), 1);
}

void TestSettingsPages::serverAndPoolSelectionActions() {
    ServersPoolsPage page;
    auto* upstreams = accessibleChild<QTableWidget>(page, "Upstream servers");
    auto* pools = accessibleChild<QTableWidget>(page, "Server pools");
    QVERIFY(upstreams && pools);
    auto* editUpstream = button(*upstreams->parentWidget(), QString::fromUtf8("Edit…"));
    auto* deleteUpstream = button(*upstreams->parentWidget(), "Delete");
    auto* test = button(*upstreams->parentWidget(), "Test");
    auto* editPool = button(*pools->parentWidget(), QString::fromUtf8("Edit…"));
    auto* deletePool = button(*pools->parentWidget(), "Delete");
    QVERIFY(editUpstream && deleteUpstream && test && editPool && deletePool);
    QVERIFY(!editUpstream->isEnabled() && !deleteUpstream->isEnabled() && !test->isEnabled());
    QVERIFY(!editPool->isEnabled() && !deletePool->isEnabled());
    const Config config = routingConfig();
    page.setUpstreams(config.upstreams);
    page.setPools(config.pools);
    QCOMPARE(upstreams->item(0, 4)->text(), QStringLiteral("Not tested"));
    page.setUpstreamStatus(0, QStringLiteral("21 ms"), false);
    QCOMPARE(upstreams->item(0, 4)->text(), QStringLiteral("21 ms"));
    page.setUpstreams(config.upstreams);
    QCOMPARE(upstreams->item(0, 4)->text(), QStringLiteral("Not tested"));
    QCOMPARE(pools->item(0, 1)->text(),
             QCoreApplication::translate("PoolDialog", "Failover (Priority order)"));
    QCOMPARE(page.selectedUpstreamRow(), -1);
    QCOMPARE(page.selectedPoolRow(), -1);
    QVERIFY(!editUpstream->isEnabled() && !editPool->isEnabled());
    QSignalSpy edits(&page, &ServersPoolsPage::editUpstreamRequested);
    QSignalSpy deletes(&page, &ServersPoolsPage::deleteUpstreamRequested);
    QSignalSpy tests(&page, &ServersPoolsPage::testUpstreamRequested);
    QSignalSpy poolEdits(&page, &ServersPoolsPage::editPoolRequested);
    QSignalSpy poolDeletes(&page, &ServersPoolsPage::deletePoolRequested);
    QVERIFY(edits.isValid() && deletes.isValid() && tests.isValid()
            && poolEdits.isValid() && poolDeletes.isValid());
    page.selectUpstreamRow(0);
    QVERIFY(editUpstream->isEnabled() && deleteUpstream->isEnabled() && test->isEnabled());
    QVERIFY(!editPool->isEnabled() && !deletePool->isEnabled());
    editUpstream->click();
    deleteUpstream->click();
    test->click();
    pools->selectRow(0);
    QCOMPARE(page.selectedPoolRow(), 0);
    QVERIFY(editPool->isEnabled() && deletePool->isEnabled());
    editPool->click();
    deletePool->click();
    for (const auto* spy : {&edits, &deletes, &tests, &poolEdits, &poolDeletes}) {
        QCOMPARE(spy->count(), 1);
        QCOMPARE(spy->at(0).at(0).toInt(), 0);
    }
    QCOMPARE(upstreams->rowCount(), 1);
    QCOMPARE(pools->rowCount(), 1);
    page.setUpstreams({});
    page.setPools({});
    QVERIFY(!editUpstream->isEnabled() && !deleteUpstream->isEnabled() && !test->isEnabled());
    QVERIFY(!editPool->isEnabled() && !deletePool->isEnabled());
}

void TestSettingsPages::overviewLatencyTransitions() {
    OverviewPage page;
    for (auto* group : page.findChildren<QGroupBox*>()) {
        QVERIFY(group->title() != QStringLiteral("Protection"));
    }
    QVERIFY(!button(page, QStringLiteral("Start / Stop")));
    QVERIFY(!button(page, QStringLiteral("Save Changes")));
    QVERIFY(!button(page, QStringLiteral("Flush Cache")));
    auto* table = accessibleChild<QTableWidget>(page, "Upstream latency table");
    QVERIFY(table);
    page.setUpstreamCount(2);
    page.setUpstreamRow(0, "offline", "dot", "resolver.example");
    page.setUpstreamRow(1, "backup", "plain", "192.0.2.2");
    QCOMPARE(table->item(0, 3)->text(), QStringLiteral("Not tested"));
    page.setLatency(0, OverviewPage::LatencyState::Testing, {});
    QCOMPARE(table->item(0, 3)->text(), QString::fromUtf8("Testing…"));
    QCOMPARE(table->item(0, 3)->foreground().color(), Theme::warning());
    page.setLatency(0, OverviewPage::LatencyState::Success, "12 ms");
    QCOMPARE(table->item(0, 3)->text(), QString::fromUtf8("Success — 12 ms"));
    QCOMPARE(table->item(0, 3)->foreground().color(), Theme::success());
    page.setLatency(0, OverviewPage::LatencyState::Failure, "timeout");
    QCOMPARE(table->item(0, 3)->text(), QString::fromUtf8("Failure — timeout"));
    QCOMPARE(table->item(0, 3)->foreground().color(), Theme::danger());
    page.setLatency(0, OverviewPage::LatencyState::Success, {});
    QCOMPARE(table->item(0, 3)->text(), QStringLiteral("Success"));
    page.setLatency(1, OverviewPage::LatencyState::Failure, {});
    QCOMPARE(table->item(1, 3)->text(), QStringLiteral("Failure"));
    page.clearLatency();
    for (int row = 0; row < table->rowCount(); ++row) {
        QCOMPARE(table->item(row, 3)->text(), QStringLiteral("Not tested"));
        QCOMPARE(table->item(row, 3)->foreground().color(), Theme::textMuted());
    }
    QCOMPARE(table->item(0, 0)->text(), QStringLiteral("offline"));
    QCOMPARE(table->item(1, 2)->text(), QStringLiteral("192.0.2.2"));
}

void TestSettingsPages::systemLogAppendAndClear() {
    SystemLogPage page;
    auto* log = accessibleChild<QPlainTextEdit>(page, "System diagnostics log");
    QVERIFY(log);
    QVERIFY(log->isReadOnly());
    QVERIFY(log->toPlainText().isEmpty());
    page.appendLine(QStringLiteral("first <literal>"));
    page.appendLine(QString::fromUtf8("second — diagnostics"));
    QCOMPARE(log->toPlainText(), QString::fromUtf8("first <literal>\nsecond — diagnostics"));
    page.resize(360, 180);
    page.show();
    for (int line = 0; line < 160; ++line) {
        page.appendLine(QStringLiteral("diagnostic line %1").arg(line));
    }
    QCoreApplication::processEvents();
    auto* scrollBar = log->verticalScrollBar();
    QVERIFY(scrollBar->maximum() > 0);
    scrollBar->setValue(0);
    page.appendLine(QStringLiteral("new line while reading history"));
    QCoreApplication::processEvents();
    QCOMPARE(scrollBar->value(), 0);
    scrollBar->setValue(scrollBar->maximum());
    page.appendLine(QStringLiteral("newest line while following"));
    QCoreApplication::processEvents();
    QCOMPARE(scrollBar->value(), scrollBar->maximum());
    auto* clear = button(page, "Clear Log");
    auto* folder = button(page, "Open Data Folder");
    QVERIFY(clear && folder);
    QSignalSpy open(&page, &SystemLogPage::openDataFolderRequested);
    QVERIFY(open.isValid());
    clear->click();
    QVERIFY(log->toPlainText().isEmpty());
    QCOMPARE(open.count(), 0);
    page.appendLine(QStringLiteral("after clear"));
    QCOMPARE(log->toPlainText(), QStringLiteral("after clear"));
    page.clear();
    QVERIFY(log->toPlainText().isEmpty());
    folder->click();
    QCOMPARE(open.count(), 1);
    page.hide();
}

QTEST_MAIN(TestSettingsPages)
#include "test_settingspages.moc"
