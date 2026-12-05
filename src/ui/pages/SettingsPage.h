#pragma once

#include <QString>
#include <QWidget>

#include "core/Config.h"

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QSpinBox;

// Scrollable grouped settings form. Display only: values are read and written
// through setValues()/values(); the page never persists anything itself.
class SettingsPage : public QWidget {
    Q_OBJECT

public:
    explicit SettingsPage(QWidget* parent = nullptr);

    void setValues(const Config& config);
    // Fills only the settings fields into an existing config, leaving upstreams,
    // pools and rules untouched.
    void applyTo(Config& config) const;

signals:
    void saveRequested();
    void reloadRequested();
    void installServiceRequested();
    void uninstallServiceRequested();
    void startServiceRequested();
    void stopServiceRequested();
    void enableServiceAutostartRequested();
    void disableServiceAutostartRequested();
    void refreshServiceStatusRequested();
    void openDataFolderRequested();

public slots:
    void setServiceStatus(const QString& text);

private:
    QComboBox* languageCombo_ = nullptr;
    QLabel* languageInfo_ = nullptr;
    QCheckBox* forwardProxyCheck_ = nullptr;
    QSpinBox* forwardProxyPort_ = nullptr;
    QLineEdit* forwardProxyUsername_ = nullptr;
    QLineEdit* forwardProxyPassword_ = nullptr;
    QSpinBox* forwardProxyMaxClients_ = nullptr;
    QSpinBox* forwardProxyIdleTimeout_ = nullptr;
    QCheckBox* forwardProxyAllowPlainHttp_ = nullptr;
    QLabel* forwardProxyInfo_ = nullptr;
    QCheckBox* upstreamProxyCheck_ = nullptr;
    QComboBox* upstreamProxyType_ = nullptr;
    QLineEdit* upstreamProxyAddress_ = nullptr;
    QSpinBox* upstreamProxyPort_ = nullptr;
    QLineEdit* upstreamProxyUsername_ = nullptr;
    QLineEdit* upstreamProxyPassword_ = nullptr;
    QLabel* upstreamProxyInfo_ = nullptr;
    int upstreamProxySuggestedPort_ = 1080;
    QSpinBox* portSpin_ = nullptr;
    QSpinBox* cacheSpin_ = nullptr;
    QSpinBox* minTtlSpin_ = nullptr;
    QSpinBox* maxTtlSpin_ = nullptr;
    QSpinBox* negativeTtlSpin_ = nullptr;
    QCheckBox* systemDnsCheck_ = nullptr;
    QCheckBox* ipv6Check_ = nullptr;
    QCheckBox* leakPreventCheck_ = nullptr;
    QCheckBox* dnssecCheck_ = nullptr;
    QCheckBox* autostartCheck_ = nullptr;
    QCheckBox* closeToTrayCheck_ = nullptr;
    QComboBox* logLevelCombo_ = nullptr;
    QLineEdit* logFileEdit_ = nullptr;
    QLabel* serviceStatus_ = nullptr;
};
