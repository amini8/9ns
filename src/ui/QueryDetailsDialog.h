#pragma once

#include <QDialog>

#include "core/Resolver.h"

class QString;
class QTabWidget;

class QueryDetailsDialog : public QDialog {
    Q_OBJECT

public:
    explicit QueryDetailsDialog(const ResolveEvent& event, QWidget* parent = nullptr);
    ~QueryDetailsDialog() override = default;

private:
    void populate(const ResolveEvent& event);

    static QWidget* createPacketPage(const dns::Bytes& packet, const QString& missingPacketMessage,
                                     QWidget* parent);
    static QString formatHexDump(const dns::Bytes& data);

    QTabWidget* tabs_ = nullptr;
};
