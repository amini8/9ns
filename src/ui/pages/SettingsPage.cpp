#include "ui/pages/SettingsPage.h"

#include <QCheckBox>
#include <QComboBox>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QScrollArea>
#include <QSpinBox>
#include <QVBoxLayout>

#include "ui/Localization.h"
#include "ui/Theme.h"

SettingsPage::SettingsPage(QWidget* parent) : QWidget(parent) {
    auto* outer = new QVBoxLayout(this);
    outer->setContentsMargins(0, 0, 0, 0);

    auto* scroll = new QScrollArea(this);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    auto* body = new QWidget(scroll);
    auto* root = new QVBoxLayout(body);
    root->setContentsMargins(Theme::spacingNormal(), Theme::spacingNormal(), Theme::spacingNormal(), Theme::spacingNormal());
    root->setSpacing(Theme::spacingNormal());

    auto* languageBox = new QGroupBox(tr("Language"), body);
    auto* languageForm = new QFormLayout(languageBox);
    languageCombo_ = new QComboBox(languageBox);
    languageCombo_->setObjectName(QStringLiteral("languageSelector"));
    for (const auto& language : Localization::languages()) {
        languageCombo_->addItem(language.second, language.first);
    }
    const int selectedLanguage = languageCombo_->findData(Localization::preferredLanguage());
    languageCombo_->setCurrentIndex(selectedLanguage >= 0 ? selectedLanguage : 0);
    languageForm->addRow(tr("&Language:"), languageCombo_);
    languageInfo_ = new QLabel(tr("Language changes take effect after restarting 9NS."), languageBox);
    languageInfo_->setObjectName(QStringLiteral("languageRestartInfo"));
    languageInfo_->setWordWrap(true);
    languageForm->addRow(languageInfo_);
    connect(languageCombo_, &QComboBox::currentIndexChanged, this, [this](int index) {
        const QString code = languageCombo_->itemData(index).toString();
        if (code == Localization::preferredLanguage()) return;
        languageInfo_->setText(Localization::setPreferredLanguage(code)
            ? tr("Restart 9NS to apply the selected language.")
            : tr("The language preference could not be saved."));
    });
    root->addWidget(languageBox);

    // Listener & cache
    auto* listenerBox = new QGroupBox(tr("Listener & Cache"), body);
    auto* listenerForm = new QFormLayout(listenerBox);
    portSpin_ = new QSpinBox(listenerBox);
    portSpin_->setRange(1, 65535);
    portSpin_->setToolTip(tr("UDP/TCP port 9NS listens on (53 for system DNS)"));
    listenerForm->addRow(tr("Listen &port:"), portSpin_);
    cacheSpin_ = new QSpinBox(listenerBox);
    cacheSpin_->setRange(0, 1000000);
    cacheSpin_->setToolTip(tr("Maximum cached replies (0 turns the cache off)"));
    listenerForm->addRow(tr("&Cache entries:"), cacheSpin_);
    minTtlSpin_ = new QSpinBox(listenerBox);
    minTtlSpin_->setRange(0, 86400);
    minTtlSpin_->setToolTip(tr("Minimum TTL applied to upstream replies (0 keeps upstream TTL)"));
    listenerForm->addRow(tr("Minimum &TTL (s):"), minTtlSpin_);
    maxTtlSpin_ = new QSpinBox(listenerBox);
    maxTtlSpin_->setRange(0, 86400);
    maxTtlSpin_->setToolTip(tr("Maximum TTL applied to upstream replies"));
    listenerForm->addRow(tr("Ma&ximum TTL (s):"), maxTtlSpin_);
    negativeTtlSpin_ = new QSpinBox(listenerBox);
    negativeTtlSpin_->setRange(0, 86400);
    negativeTtlSpin_->setToolTip(tr("TTL for negative (NXDOMAIN) replies"));
    listenerForm->addRow(tr("&Negative TTL (s):"), negativeTtlSpin_);
    root->addWidget(listenerBox);

    auto* forwardBox = new QGroupBox(tr("Inbound Proxy (local applications → destinations)"), body);
    auto* forwardForm = new QFormLayout(forwardBox);
    forwardBox->setToolTip(tr("Accepts local application connections on loopback only. Save and restart the engine to apply changes."));
    forwardProxyCheck_ = new QCheckBox(tr("Enable local SOCKS / HTTP proxy"), forwardBox);
    forwardProxyCheck_->setObjectName(QStringLiteral("forwardProxyEnabled"));
    forwardForm->addRow(forwardProxyCheck_);
    forwardProxyPort_ = new QSpinBox(forwardBox);
    forwardProxyPort_->setObjectName(QStringLiteral("forwardProxyPort"));
    forwardProxyPort_->setRange(1, 65535);
    forwardForm->addRow(tr("Proxy port:"), forwardProxyPort_);
    forwardProxyUsername_ = new QLineEdit(forwardBox);
    forwardProxyUsername_->setObjectName(QStringLiteral("forwardProxyUsername"));
    forwardProxyUsername_->setLayoutDirection(Qt::LeftToRight);
    forwardProxyUsername_->setToolTip(tr("Optional authentication: set both username and password. SOCKS4 is unavailable when authentication is enabled."));
    forwardForm->addRow(tr("Username:"), forwardProxyUsername_);
    forwardProxyPassword_ = new QLineEdit(forwardBox);
    forwardProxyPassword_->setObjectName(QStringLiteral("forwardProxyPassword"));
    forwardProxyPassword_->setLayoutDirection(Qt::LeftToRight);
    forwardProxyPassword_->setEchoMode(QLineEdit::Password);
    forwardProxyPassword_->setToolTip(tr("Credentials are stored in the protected configuration file, not encrypted. Authentication is for local applications only."));
    forwardForm->addRow(tr("Password:"), forwardProxyPassword_);
    forwardProxyMaxClients_ = new QSpinBox(forwardBox);
    forwardProxyMaxClients_->setObjectName(QStringLiteral("forwardProxyMaxClients"));
    forwardProxyMaxClients_->setRange(1, 1024);
    forwardProxyMaxClients_->setToolTip(tr("Concurrent client connections"));
    forwardForm->addRow(tr("Maximum clients:"), forwardProxyMaxClients_);
    forwardProxyIdleTimeout_ = new QSpinBox(forwardBox);
    forwardProxyIdleTimeout_->setObjectName(QStringLiteral("forwardProxyIdleTimeout"));
    forwardProxyIdleTimeout_->setRange(5, 3600);
    forwardProxyIdleTimeout_->setSuffix(tr(" s"));
    forwardProxyIdleTimeout_->setToolTip(tr("Close a tunnel after this much silence"));
    forwardForm->addRow(tr("Idle timeout:"), forwardProxyIdleTimeout_);
    forwardProxyAllowPlainHttp_ = new QCheckBox(tr("Also forward plain HTTP requests"), forwardBox);
    forwardProxyAllowPlainHttp_->setObjectName(QStringLiteral("forwardProxyAllowPlainHttp"));
    forwardProxyAllowPlainHttp_->setToolTip(
        tr("Unchecked: only CONNECT and SOCKS tunnels are accepted; plain requests get 405"));
    forwardForm->addRow(forwardProxyAllowPlainHttp_);
    forwardProxyInfo_ = new QLabel(
        tr("The listener is loopback-only; loopback and unspecified destinations are refused. "
           "SOCKS5, SOCKS4a and HTTP CONNECT "
           "share this port. TCP CONNECT only—no SOCKS BIND or UDP ASSOCIATE. Use SOCKS5h or SOCKS4a "
           "to send hostnames through 9NS for DNS rules and logging. Optional authentication requires "
           "both username and password and disables SOCKS4/4a. SOCKS5 username/password and HTTP "
           "Basic authentication are not encrypted on the local connection. Plain HTTP forwarding "
           "is optional and unencrypted."), forwardBox);
    forwardProxyInfo_->setObjectName(QStringLiteral("forwardProxyInfo"));
    forwardProxyInfo_->setWordWrap(true);
    forwardProxyInfo_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    forwardForm->addRow(forwardProxyInfo_);
    auto updateForwardFields = [this](bool enabled) {
        forwardProxyPort_->setEnabled(enabled);
        forwardProxyUsername_->setEnabled(enabled);
        forwardProxyPassword_->setEnabled(enabled);
        forwardProxyMaxClients_->setEnabled(enabled);
        forwardProxyIdleTimeout_->setEnabled(enabled);
        forwardProxyAllowPlainHttp_->setEnabled(enabled);
    };
    connect(forwardProxyCheck_, &QCheckBox::toggled, this, updateForwardFields);
    updateForwardFields(false);
    root->addWidget(forwardBox);

    auto* upstreamBox = new QGroupBox(tr("Outbound DNS Proxy (9NS → DNS servers)"), body);
    upstreamBox->setToolTip(tr("Send supported DNS queries through a corporate SOCKS5 or HTTP proxy. "
                               "Queries fail rather than falling back to direct connections; resolution "
                               "of the proxy's own hostname occurs outside the tunnel. "
                               "Save and restart the engine to apply changes."));
    auto* upstreamForm = new QFormLayout(upstreamBox);
    upstreamProxyCheck_ = new QCheckBox(tr("Route supported DNS transports through this proxy"), upstreamBox);
    upstreamProxyCheck_->setObjectName(QStringLiteral("upstreamProxyEnabled"));
    upstreamForm->addRow(upstreamProxyCheck_);
    upstreamProxyType_ = new QComboBox(upstreamBox);
    upstreamProxyType_->setObjectName(QStringLiteral("upstreamProxyType"));
    upstreamProxyType_->setEditable(false);
    upstreamProxyType_->addItems({QStringLiteral("socks5"), QStringLiteral("http")});
    upstreamProxyType_->setToolTip(tr("DoH and ODoH require HTTP. SOCKS5 supports TCP-based DNS transports only."));
    upstreamForm->addRow(tr("&Type:"), upstreamProxyType_);
    upstreamProxyAddress_ = new QLineEdit(upstreamBox);
    upstreamProxyAddress_->setObjectName(QStringLiteral("upstreamProxyAddress"));
    upstreamProxyAddress_->setLayoutDirection(Qt::LeftToRight);
    upstreamProxyAddress_->setPlaceholderText(tr("proxy.corp.example or 10.0.0.1"));
    upstreamForm->addRow(tr("&Address:"), upstreamProxyAddress_);
    upstreamProxyPort_ = new QSpinBox(upstreamBox);
    upstreamProxyPort_->setObjectName(QStringLiteral("upstreamProxyPort"));
    upstreamProxyPort_->setRange(1, 65535);
    upstreamForm->addRow(tr("&Port:"), upstreamProxyPort_);
    upstreamProxyUsername_ = new QLineEdit(upstreamBox);
    upstreamProxyUsername_->setObjectName(QStringLiteral("upstreamProxyUsername"));
    upstreamProxyUsername_->setLayoutDirection(Qt::LeftToRight);
    upstreamForm->addRow(tr("User&name:"), upstreamProxyUsername_);
    upstreamProxyPassword_ = new QLineEdit(upstreamBox);
    upstreamProxyPassword_->setObjectName(QStringLiteral("upstreamProxyPassword"));
    upstreamProxyPassword_->setLayoutDirection(Qt::LeftToRight);
    upstreamProxyPassword_->setEchoMode(QLineEdit::Password);
    upstreamProxyPassword_->setToolTip(
        tr("Stored in the protected configuration file, but not encrypted on disk or during proxy authentication."));
    upstreamForm->addRow(tr("Pass&word:"), upstreamProxyPassword_);
    upstreamProxyInfo_ = new QLabel(upstreamBox);
    upstreamProxyInfo_->setObjectName(QStringLiteral("upstreamProxyInfo"));
    upstreamProxyInfo_->setWordWrap(true);
    upstreamProxyInfo_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    upstreamForm->addRow(upstreamProxyInfo_);
    const auto updateUpstreamProxyType = [this](const QString& type) {
        const bool http = type == QStringLiteral("http");
        const int defaultPort = http ? 8080 : 1080;
        if (upstreamProxyPort_->value() == upstreamProxySuggestedPort_) {
            upstreamProxyPort_->setValue(defaultPort);
        }
        upstreamProxySuggestedPort_ = defaultPort;
        upstreamProxyInfo_->setText(http
            ? tr("HTTP proxy: plain DNS and DoT use TCP CONNECT; DoH and ODoH use HTTP proxying. "
                 "DoQ and DNSCrypt are unsupported. Queries fail rather than falling back directly.")
            : tr("SOCKS5: plain DNS and DoT use TCP tunnels; DoH and ODoH require an HTTP proxy. "
                 "DoQ and DNSCrypt are unsupported. Queries fail rather than falling back directly."));
    };
    connect(upstreamProxyType_, &QComboBox::currentTextChanged, this, updateUpstreamProxyType);
    updateUpstreamProxyType(upstreamProxyType_->currentText());
    auto updateUpstreamFields = [this](bool enabled) {
        upstreamProxyType_->setEnabled(enabled);
        upstreamProxyAddress_->setEnabled(enabled);
        upstreamProxyPort_->setEnabled(enabled);
        upstreamProxyUsername_->setEnabled(enabled);
        upstreamProxyPassword_->setEnabled(enabled);
    };
    connect(upstreamProxyCheck_, &QCheckBox::toggled, this, updateUpstreamFields);
    updateUpstreamFields(false);
    root->addWidget(upstreamBox);

    // Security
    auto* securityBox = new QGroupBox(tr("Security & Privacy"), body);
    auto* securityLayout = new QVBoxLayout(securityBox);
    systemDnsCheck_ = new QCheckBox(tr("Set 9NS as the Windows system DNS"), securityBox);
    ipv6Check_ = new QCheckBox(tr("Redirect IPv6 loopback (::1) as well as 127.0.0.1"), securityBox);
    leakPreventCheck_ = new QCheckBox(tr("Prevent DNS leaks (disable Smart Multi-Homed Resolution)"), securityBox);
    dnssecCheck_ = new QCheckBox(tr("DNSSEC validation (trust AD from authenticated resolvers)"), securityBox);
    securityLayout->addWidget(systemDnsCheck_);
    securityLayout->addWidget(ipv6Check_);
    securityLayout->addWidget(leakPreventCheck_);
    securityLayout->addWidget(dnssecCheck_);
    root->addWidget(securityBox);

    // Application
    auto* appBox = new QGroupBox(tr("Application & Background Operation"), body);
    auto* appLayout = new QVBoxLayout(appBox);
    autostartCheck_ = new QCheckBox(tr("Start 9NS when I sign in"), appBox);
    closeToTrayCheck_ = new QCheckBox(tr("Closing the window keeps 9NS in the tray"), appBox);
    appLayout->addWidget(autostartCheck_);
    appLayout->addWidget(closeToTrayCheck_);

    auto* serviceRow = new QHBoxLayout();
    auto* installBtn = new QPushButton(tr("Install Windows Service"), appBox);
    connect(installBtn, &QPushButton::clicked, this, &SettingsPage::installServiceRequested);
    auto* uninstallBtn = new QPushButton(tr("Uninstall Windows Service"), appBox);
    connect(uninstallBtn, &QPushButton::clicked, this, &SettingsPage::uninstallServiceRequested);
    serviceRow->addWidget(installBtn);
    serviceRow->addWidget(uninstallBtn);
    serviceRow->addStretch(1);
    appLayout->addLayout(serviceRow);
    auto* serviceStatusRow = new QHBoxLayout();
    serviceStatus_ = new QLabel(tr("Service status: checking…"), appBox);
    serviceStatus_->setObjectName(QStringLiteral("windowsServiceStatus"));
    serviceStatus_->setWordWrap(true);
    serviceStatusRow->addWidget(serviceStatus_, 1);
    auto* refreshService = new QPushButton(tr("Refresh"), appBox);
    connect(refreshService, &QPushButton::clicked, this, &SettingsPage::refreshServiceStatusRequested);
    serviceStatusRow->addWidget(refreshService);
    appLayout->addLayout(serviceStatusRow);
    auto* serviceControlRow = new QHBoxLayout();
    auto* startService = new QPushButton(tr("Start Service"), appBox);
    connect(startService, &QPushButton::clicked, this, &SettingsPage::startServiceRequested);
    auto* stopService = new QPushButton(tr("Stop Service"), appBox);
    connect(stopService, &QPushButton::clicked, this, &SettingsPage::stopServiceRequested);
    auto* enableAutostart = new QPushButton(tr("Enable Automatic Start"), appBox);
    connect(enableAutostart, &QPushButton::clicked, this, &SettingsPage::enableServiceAutostartRequested);
    auto* disableAutostart = new QPushButton(tr("Disable Automatic Start"), appBox);
    connect(disableAutostart, &QPushButton::clicked, this, &SettingsPage::disableServiceAutostartRequested);
    serviceControlRow->addWidget(startService);
    serviceControlRow->addWidget(stopService);
    appLayout->addLayout(serviceControlRow);
    auto* startupRow = new QHBoxLayout();
    startupRow->addWidget(enableAutostart);
    startupRow->addWidget(disableAutostart);
    startupRow->addStretch(1);
    appLayout->addLayout(startupRow);
    appLayout->addWidget(new QLabel(tr("Service actions are independent of saving the configuration. Disabling automatic start leaves the service manually startable and does not stop it."), appBox));
    root->addWidget(appBox);

    // Logging
    auto* logBox = new QGroupBox(tr("Logging"), body);
    auto* logForm = new QFormLayout(logBox);
    logLevelCombo_ = new QComboBox(logBox);
    logLevelCombo_->addItems({QStringLiteral("error"), QStringLiteral("info"), QStringLiteral("debug")});
    logForm->addRow(tr("Log &level:"), logLevelCombo_);
    logFileEdit_ = new QLineEdit(logBox);
    logFileEdit_->setLayoutDirection(Qt::LeftToRight);
    logFileEdit_->setToolTip(tr("Log file name inside the data folder (empty disables the log file)"));
    logForm->addRow(tr("Log &file:"), logFileEdit_);
    root->addWidget(logBox);

    root->addStretch(1);
    scroll->setWidget(body);
    outer->addWidget(scroll, 1);

    auto* actions = new QHBoxLayout();
    auto* saveBtn = new QPushButton(tr("Save Changes"), this);
    saveBtn->setDefault(true);
    connect(saveBtn, &QPushButton::clicked, this, &SettingsPage::saveRequested);
    auto* reloadBtn = new QPushButton(tr("Reload from Disk"), this);
    connect(reloadBtn, &QPushButton::clicked, this, &SettingsPage::reloadRequested);
    auto* openFolderBtn = new QPushButton(tr("Open Data Folder"), this);
    connect(openFolderBtn, &QPushButton::clicked, this, &SettingsPage::openDataFolderRequested);
    actions->addWidget(saveBtn);
    actions->addWidget(reloadBtn);
    actions->addWidget(openFolderBtn);
    actions->addStretch(1);
    outer->addLayout(actions);
}

void SettingsPage::setServiceStatus(const QString& text) {
    serviceStatus_->setText(text);
}

void SettingsPage::setValues(const Config& config) {
    forwardProxyCheck_->setChecked(config.forwardProxy.enabled);
    forwardProxyPort_->setValue(config.forwardProxy.port);
    forwardProxyUsername_->setText(QString::fromStdString(config.forwardProxy.username));
    forwardProxyPassword_->setText(QString::fromStdString(config.forwardProxy.password));
    forwardProxyMaxClients_->setValue(config.forwardProxy.maxClients);
    forwardProxyIdleTimeout_->setValue(config.forwardProxy.idleTimeoutSeconds);
    forwardProxyAllowPlainHttp_->setChecked(config.forwardProxy.allowPlainHttp);
    upstreamProxyCheck_->setChecked(config.upstreamProxy.enabled);
    upstreamProxyType_->setCurrentText(QString::fromStdString(config.upstreamProxy.type));
    upstreamProxyAddress_->setText(QString::fromStdString(config.upstreamProxy.address));
    const int defaultUpstreamProxyPort = config.upstreamProxy.type == "http" ? 8080 : 1080;
    upstreamProxySuggestedPort_ = defaultUpstreamProxyPort;
    upstreamProxyPort_->setValue(config.upstreamProxy.port == 0 ? defaultUpstreamProxyPort
                                                                : config.upstreamProxy.port);
    upstreamProxyUsername_->setText(QString::fromStdString(config.upstreamProxy.username));
    upstreamProxyPassword_->setText(QString::fromStdString(config.upstreamProxy.password));
    portSpin_->setValue(config.listenPort);
    cacheSpin_->setValue(static_cast<int>(config.cacheEntries));
    minTtlSpin_->setValue(static_cast<int>(config.minTtl));
    maxTtlSpin_->setValue(static_cast<int>(config.maxTtl));
    negativeTtlSpin_->setValue(static_cast<int>(config.negativeTtl));
    systemDnsCheck_->setChecked(config.systemDns);
    ipv6Check_->setChecked(config.ipv6Loopback);
    leakPreventCheck_->setChecked(config.preventDnsLeaks);
    dnssecCheck_->setChecked(config.dnssecValidation);
    autostartCheck_->setChecked(config.autostart);
    closeToTrayCheck_->setChecked(config.closeToTray);
    logLevelCombo_->setCurrentText(QString::fromStdString(config.logLevel));
    logFileEdit_->setText(QString::fromStdString(config.logFile));
}

void SettingsPage::applyTo(Config& config) const {
    config.forwardProxy.enabled = forwardProxyCheck_->isChecked();
    config.forwardProxy.port = static_cast<uint16_t>(forwardProxyPort_->value());
    config.forwardProxy.username = forwardProxyUsername_->text().toStdString();
    config.forwardProxy.password = forwardProxyPassword_->text().toStdString();
    config.forwardProxy.maxClients = static_cast<uint16_t>(forwardProxyMaxClients_->value());
    config.forwardProxy.idleTimeoutSeconds = static_cast<uint16_t>(forwardProxyIdleTimeout_->value());
    config.forwardProxy.allowPlainHttp = forwardProxyAllowPlainHttp_->isChecked();
    config.upstreamProxy.enabled = upstreamProxyCheck_->isChecked();
    config.upstreamProxy.type = upstreamProxyType_->currentText().toStdString();
    config.upstreamProxy.address = upstreamProxyAddress_->text().trimmed().toStdString();
    config.upstreamProxy.port = static_cast<uint16_t>(upstreamProxyPort_->value());
    config.upstreamProxy.username = upstreamProxyUsername_->text().toStdString();
    config.upstreamProxy.password = upstreamProxyPassword_->text().toStdString();
    config.listenPort = static_cast<uint16_t>(portSpin_->value());
    config.cacheEntries = static_cast<std::size_t>(cacheSpin_->value());
    config.minTtl = static_cast<uint32_t>(minTtlSpin_->value());
    config.maxTtl = static_cast<uint32_t>(maxTtlSpin_->value());
    config.negativeTtl = static_cast<uint32_t>(negativeTtlSpin_->value());
    config.systemDns = systemDnsCheck_->isChecked();
    config.ipv6Loopback = ipv6Check_->isChecked();
    config.preventDnsLeaks = leakPreventCheck_->isChecked();
    config.dnssecValidation = dnssecCheck_->isChecked();
    config.autostart = autostartCheck_->isChecked();
    config.closeToTray = closeToTrayCheck_->isChecked();
    config.logLevel = logLevelCombo_->currentText().toStdString();
    config.logFile = logFileEdit_->text().trimmed().toStdString();
}
