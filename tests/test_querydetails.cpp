#include <QtTest/QtTest>

#include <cstdint>
#include <string>

#include <QLineEdit>
#include <QApplication>
#include <QPlainTextEdit>
#include <QTabWidget>
#include <QTextBlock>
#include <QTextLayout>
#include <QTextOption>
#include <QTreeWidget>
#include <QTreeWidgetItemIterator>
#include <QWidget>

#include "core/Resolver.h"
#include "ui/QueryDetailsDialog.h"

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

dns::Bytes sampleQuery() {
    return {0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x04, 't', 'e', 's', 't', 0x00,
            0x00, 0x01, 0x00, 0x01};
}

void appendU16(dns::Bytes& packet, uint16_t value) {
    packet.push_back(static_cast<uint8_t>(value >> 8));
    packet.push_back(static_cast<uint8_t>(value & 0xff));
}

void appendAnswer(dns::Bytes& packet, uint16_t type, const dns::Bytes& rdata) {
    packet.push_back(0xc0);
    packet.push_back(0x0c);  // owner name points to the question name
    appendU16(packet, type);
    appendU16(packet, 1);    // IN class
    packet.insert(packet.end(), {0, 0, 0, 60});
    appendU16(packet, static_cast<uint16_t>(rdata.size()));
    packet.insert(packet.end(), rdata.begin(), rdata.end());
}

dns::Bytes serviceRecordResponse() {
    dns::Bytes packet = sampleQuery();
    packet[2] = 0x81;  // response, recursion desired
    packet[3] = 0x80;  // recursion available, NOERROR
    packet[7] = 3;     // three answers
    appendAnswer(packet, dns::kTypeCname, {3, 'w', 'w', 'w', 0xc0, 0x0c});
    appendAnswer(packet, dns::kTypeMx, {0, 10, 4, 'm', 'a', 'i', 'l', 0xc0, 0x0c});
    appendAnswer(packet, dns::kTypeSrv,
                 {0, 10, 0, 20, 0x13, 0xc4,
                  4, '_', 's', 'i', 'p', 4, '_', 't', 'c', 'p',
                  7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 4, 't', 'e', 's', 't', 0});
    return packet;
}

ResolveEvent makeEvent(bool includeResponse) {
    ResolveEvent event;
    event.clientIp = "127.0.0.1";
    event.queryName = "example.test";
    event.queryType = dns::kTypeA;
    event.action = "Resolved";
    event.target = "test-upstream";
    event.usedServer = "test-upstream";
    event.latencyMs = 12;
    event.query = sampleQuery();

    if (includeResponse) {
        dns::Query query;
        if (dns::parseQuery(event.query, query)) {
            event.response = dns::makeLocalIpResponse(event.query, query, "192.0.2.44");
        }
    }
    return event;
}

bool treeContainsText(QTreeWidget* tree, const QString& text) {
    QTreeWidgetItemIterator item(tree);
    for (; *item; ++item) {
        if ((*item)->text(0).contains(text) || (*item)->text(1).contains(text)) return true;
    }
    return false;
}

QTreeWidgetItem* treeItemContaining(QTreeWidget* tree, const QString& text) {
    QTreeWidgetItemIterator item(tree);
    for (; *item; ++item) {
        if ((*item)->text(0).contains(text) || (*item)->text(1).contains(text)) return *item;
    }
    return nullptr;
}

}  
std::string dnsSecStatusToString(DnsSecStatus status) {
    switch (status) {
        case DnsSecStatus::Secure: return "Secure";
        case DnsSecStatus::Insecure: return "Insecure";
        case DnsSecStatus::Bogus: return "Bogus";
        case DnsSecStatus::Indeterminate: return "Indeterminate";
    }
    return "Unknown";
}

class TestQueryDetails : public QObject {
    Q_OBJECT

private slots:
    void separatesQueryAndResponsePackets();
    void explainsMissingResponseAndUndecodablePackets();
    void exposesRawHexForOpaqueRecordData();
    void decodesCnameMxAndSrvRecords();
    void keepsMalformedRecordRdataOpaque();
    void filtersDecodedFieldsAndHexDump();
    void hexDumpRemainsLeftToRightUnderRtl();
    void filtersMaximumSizePacket();
};

void TestQueryDetails::separatesQueryAndResponsePackets() {
    QueryDetailsDialog dialog(makeEvent(true));
    auto* tabs = dialog.findChild<QTabWidget*>();
    QVERIFY(tabs);
    QCOMPARE(tabs->count(), 3);
    QCOMPARE(tabs->tabText(0), QStringLiteral("Summary"));
    QVERIFY(tabs->tabText(1).startsWith(QStringLiteral("Query (")));
    QVERIFY(tabs->tabText(2).startsWith(QStringLiteral("Response (")));

    auto* queryTree = tabs->widget(1)->findChild<QTreeWidget*>();
    auto* responseTree = tabs->widget(2)->findChild<QTreeWidget*>();
    auto* queryHex = tabs->widget(1)->findChild<QPlainTextEdit*>();
    auto* responseHex = tabs->widget(2)->findChild<QPlainTextEdit*>();
    QVERIFY(queryTree);
    QVERIFY(responseTree);
    QVERIFY(queryHex);
    QVERIFY(responseHex);

    QVERIFY(treeContainsText(queryTree, QStringLiteral("Questions (1)")));
    QVERIFY(treeContainsText(queryTree, QStringLiteral("Answers (0)")));
    QVERIFY(treeContainsText(responseTree, QStringLiteral("Answers (1)")));
    QVERIFY(treeContainsText(responseTree, QStringLiteral("192.0.2.44")));
    QVERIFY(queryHex->toPlainText().contains(QStringLiteral("exa")));
    QVERIFY(queryHex->toPlainText().contains(QStringLiteral("mple.test")));
    QVERIFY(queryHex->toPlainText() != responseHex->toPlainText());
}

void TestQueryDetails::explainsMissingResponseAndUndecodablePackets() {
    ResolveEvent event = makeEvent(false);
    event.query = {0x12, 0x34, 0x01};

    QueryDetailsDialog dialog(event);
    auto* tabs = dialog.findChild<QTabWidget*>();
    QVERIFY(tabs);

    auto* queryTree = tabs->widget(1)->findChild<QTreeWidget*>();
    auto* responseTree = tabs->widget(2)->findChild<QTreeWidget*>();
    QVERIFY(queryTree);
    QVERIFY(responseTree);
    QVERIFY(treeContainsText(queryTree, QStringLiteral("Packet could not be decoded")));
    QVERIFY(treeContainsText(responseTree, QStringLiteral("No response packet was captured")));
}

void TestQueryDetails::exposesRawHexForOpaqueRecordData() {
    ResolveEvent event = makeEvent(false);
    event.query = sampleQuery();
    event.queryType = 16;  // TXT: the parser retains this RDATA but only formats its byte count.
    event.query[event.query.size() - 4] = 0;
    event.query[event.query.size() - 3] = 16;
    event.response = event.query;
    event.response[2] = 0x81;  // QR=1, RD=1
    event.response[3] = 0x80;  // RA=1, NOERROR
    event.response[7] = 1;     // one answer
    const dns::Bytes answer{0xC0, 0x0C, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00,
                            0x00, 0x3C, 0x00, 0x04, 0x03, 't', 'x', 't'};
    event.response.insert(event.response.end(), answer.begin(), answer.end());

    QueryDetailsDialog dialog(event);
    auto* tabs = dialog.findChild<QTabWidget*>();
    QVERIFY(tabs);
    auto* responseTree = tabs->widget(2)->findChild<QTreeWidget*>();
    QVERIFY(responseTree);
    QVERIFY(treeContainsText(responseTree, QStringLiteral("Raw RDATA (hex)")));
    QVERIFY(treeContainsText(responseTree, QStringLiteral("03 74 78 74")));
}

void TestQueryDetails::decodesCnameMxAndSrvRecords() {
    ResolveEvent event = makeEvent(false);
    event.response = serviceRecordResponse();

    QueryDetailsDialog dialog(event);
    auto* tabs = dialog.findChild<QTabWidget*>();
    QVERIFY(tabs);
    auto* responseTree = tabs->widget(2)->findChild<QTreeWidget*>();
    QVERIFY(responseTree);

    QVERIFY(treeContainsText(responseTree, QStringLiteral("Target: www.example.test")));
    QVERIFY(treeContainsText(responseTree, QStringLiteral("Preference: 10")));
    QVERIFY(treeContainsText(responseTree, QStringLiteral("Exchange: mail.example.test")));
    QVERIFY(treeContainsText(responseTree, QStringLiteral("Priority: 10")));
    QVERIFY(treeContainsText(responseTree, QStringLiteral("Weight: 20")));
    QVERIFY(treeContainsText(responseTree, QStringLiteral("Port: 5060")));
    QVERIFY(treeContainsText(responseTree, QStringLiteral("Target: _sip._tcp.example.test")));
}

void TestQueryDetails::keepsMalformedRecordRdataOpaque() {
    dns::Bytes packet = sampleQuery();
    packet[2] = 0x81;
    packet[3] = 0x80;
    packet[7] = 2;
    appendAnswer(packet, dns::kTypeMx, {0, 10, 4});
    appendAnswer(packet, dns::kTypeCname, {0xc0, 0x0c});

    dns::ParsedMessage message;
    QVERIFY(dns::parseMessage(packet, message));
    QCOMPARE(message.answers.size(), size_t(2));
    QCOMPARE(message.answers[0].dataFormatted, std::string("3 bytes"));
    QCOMPARE(message.answers[1].dataFormatted, std::string("Target: example.test"));
}

void TestQueryDetails::filtersDecodedFieldsAndHexDump() {
    ResolveEvent event = makeEvent(false);
    event.response = serviceRecordResponse();
    QueryDetailsDialog dialog(event);
    auto* tabs = dialog.findChild<QTabWidget*>();
    QVERIFY(tabs);

    QWidget* responsePage = tabs->widget(2);
    auto* fieldFilter = responsePage->findChild<QLineEdit*>(QStringLiteral("decodedFieldFilter"));
    auto* tree = responsePage->findChild<QTreeWidget*>(QStringLiteral("decodedFieldsTree"));
    auto* hexFilter = responsePage->findChild<QLineEdit*>(QStringLiteral("hexDumpFilter"));
    auto* hexView = responsePage->findChild<QPlainTextEdit*>(QStringLiteral("packetHexDump"));
    QVERIFY(fieldFilter);
    QVERIFY(tree);
    QVERIFY(hexFilter);
    QVERIFY(hexView);

    fieldFilter->setText(QStringLiteral("Exchange: mail.example.test"));
    auto* mxItem = treeItemContaining(tree, QStringLiteral("MX"));
    auto* srvItem = treeItemContaining(tree, QStringLiteral("SRV"));
    QVERIFY(mxItem);
    QVERIFY(srvItem);
    QVERIFY(!mxItem->isHidden());
    QVERIFY(srvItem->isHidden());
    fieldFilter->clear();
    QVERIFY(!srvItem->isHidden());

    const QString fullDump = hexView->toPlainText();
    hexFilter->setText(QStringLiteral("not-present"));
    QTRY_VERIFY(hexView->toPlainText().contains(QStringLiteral("No hex dump lines match")));
    hexFilter->setText(QStringLiteral("13 c4"));
    QTRY_VERIFY(hexView->toPlainText().contains(QStringLiteral("13 c4")) &&
                hexView->toPlainText().count(QLatin1Char('\n')) < fullDump.count(QLatin1Char('\n')));
    hexFilter->clear();
    QCOMPARE(hexView->toPlainText(), fullDump);
}

void TestQueryDetails::hexDumpRemainsLeftToRightUnderRtl() {
    const ApplicationLayoutDirectionGuard restoreDirection;
    QApplication::setLayoutDirection(Qt::RightToLeft);

    QueryDetailsDialog dialog(makeEvent(true));
    auto* tabs = dialog.findChild<QTabWidget*>();
    QVERIFY(tabs);
    QWidget* queryPage = tabs->widget(1);
    auto* hexFilter = queryPage->findChild<QLineEdit*>(QStringLiteral("hexDumpFilter"));
    auto* hexView = queryPage->findChild<QPlainTextEdit*>(QStringLiteral("packetHexDump"));
    QVERIFY(hexFilter && hexView);
    QCOMPARE(hexFilter->layoutDirection(), Qt::LeftToRight);
    QCOMPARE(hexView->layoutDirection(), Qt::LeftToRight);
    QCOMPARE(hexView->document()->defaultTextOption().textDirection(), Qt::LeftToRight);
}

void TestQueryDetails::filtersMaximumSizePacket() {
    ResolveEvent event = makeEvent(false);
    event.response = dns::Bytes(65535, 0);
    QueryDetailsDialog dialog(event);
    auto* tabs = dialog.findChild<QTabWidget*>();
    QVERIFY(tabs);
    QWidget* responsePage = tabs->widget(2);
    auto* hexFilter = responsePage->findChild<QLineEdit*>(QStringLiteral("hexDumpFilter"));
    auto* hexView = responsePage->findChild<QPlainTextEdit*>(QStringLiteral("packetHexDump"));
    QVERIFY(hexFilter);
    QVERIFY(hexView);

    hexFilter->setText(QStringLiteral("not-present"));
    QTRY_VERIFY(hexView->toPlainText().startsWith(QStringLiteral("No hex dump lines match")));
    hexFilter->setText(QStringLiteral("0"));
    QTRY_VERIFY(hexView->toPlainText().count(QLatin1Char('\n')) == 4095);
    QVERIFY(hexView->toPlainText().contains(QStringLiteral("0000")));
    int checkedBlockCount = 0;
    for (QTextBlock block = hexView->document()->begin(); block.isValid(); block = block.next()) {
        const auto formats = block.layout()->formats();
        const qsizetype firstMatch = block.text().indexOf(QLatin1Char('0'));
        QVERIFY(firstMatch >= 0);
        QCOMPARE(formats.size(), qsizetype(1));
        QCOMPARE(formats.front().start, static_cast<int>(firstMatch));
        QCOMPARE(formats.front().length, 1);
        ++checkedBlockCount;
    }
    QCOMPARE(checkedBlockCount, 4096);
}

QTEST_MAIN(TestQueryDetails)
#include "test_querydetails.moc"
