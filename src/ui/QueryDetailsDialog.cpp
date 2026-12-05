#include "ui/QueryDetailsDialog.h"

#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <QDialogButtonBox>
#include <QFontDatabase>
#include <QHeaderView>
#include <QLineEdit>
#include <QPalette>
#include <QPlainTextEdit>
#include <QScrollBar>
#include <QStringList>
#include <QStringView>
#include <QSplitter>
#include <QTabWidget>
#include <QTimer>
#include <QTextCharFormat>
#include <QTextDocument>
#include <QTextOption>
#include <QSyntaxHighlighter>
#include <QTreeWidget>
#include <QTreeWidgetItem>
#include <QVBoxLayout>

namespace {

QTreeWidget* createTree(QWidget* parent) {
    auto* tree = new QTreeWidget(parent);
    tree->setHeaderLabels(QStringList{QObject::tr("Field / Section"), QObject::tr("Value")});
    tree->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    tree->header()->setSectionResizeMode(1, QHeaderView::Stretch);
    tree->setUniformRowHeights(true);
    return tree;
}

bool filterTreeItem(QTreeWidgetItem* item, const QString& filter, bool ancestorMatches) {
    const bool selfMatches = ancestorMatches ||
                             item->text(0).contains(filter, Qt::CaseInsensitive) ||
                             item->text(1).contains(filter, Qt::CaseInsensitive);
    bool childMatches = false;
    for (int i = 0; i < item->childCount(); ++i) {
        childMatches = filterTreeItem(item->child(i), filter, selfMatches) || childMatches;
    }

    const bool visible = filter.isEmpty() || selfMatches || childMatches;
    item->setHidden(!visible);
    if (!filter.isEmpty() && childMatches) {
        item->setExpanded(true);
    }
    return visible;
}

void applyTreeFilter(QTreeWidget* tree, const QString& query) {
    const QString filter = query.trimmed();
    for (int i = 0; i < tree->topLevelItemCount(); ++i) {
        filterTreeItem(tree->topLevelItem(i), filter, false);
    }
}

struct HexLineSpan {
    qsizetype offset = 0;
    qsizetype length = 0;
};

std::vector<HexLineSpan> indexHexDumpLines(const QString& dump) {
    std::vector<HexLineSpan> spans;
    qsizetype start = 0;
    while (start < dump.size()) {
        qsizetype end = dump.indexOf(QLatin1Char('\n'), start);
        if (end < 0) {
            end = dump.size();
        }
        if (end > start) {
            spans.push_back({start, end - start});
        }
        start = end + 1;
    }
    return spans;
}

struct FilteredHexDump {
    QString text;
    bool hasMatches = false;
};

FilteredHexDump filteredHexDump(const QString& fullDump,
                                const std::vector<HexLineSpan>& lines,
                                const QString& query) {
    const QString filter = query.trimmed();
    if (filter.isEmpty()) {
        return {fullDump, true};
    }

    const QStringView dumpView(fullDump.constData(), fullDump.size());
    const QStringView filterView(filter.constData(), filter.size());
    QString output;
    bool hasMatches = false;
    for (const HexLineSpan& span : lines) {
        const QStringView line = dumpView.mid(span.offset, span.length);
        if (line.indexOf(filterView, 0, Qt::CaseInsensitive) >= 0) {
            if (hasMatches) {
                output += QLatin1Char('\n');
            }
            output += line;
            hasMatches = true;
        }
    }
    if (!hasMatches) {
        return {QObject::tr("No hex dump lines match '%1'.").arg(filter), false};
    }
    return {std::move(output), true};
}

class HexDumpHighlighter final : public QSyntaxHighlighter {
public:
    HexDumpHighlighter(QTextDocument* document, const QPalette& palette)
        : QSyntaxHighlighter(document) {
        format_.setBackground(palette.color(QPalette::Highlight));
        format_.setForeground(palette.color(QPalette::HighlightedText));
    }

    bool setSearchText(const QString& search) {
        if (search_ == search) {
            return false;
        }
        search_ = search;
        return true;
    }

protected:
    void highlightBlock(const QString& text) override {
        if (search_.isEmpty()) {
            return;
        }
        const qsizetype match = text.indexOf(search_, 0, Qt::CaseInsensitive);
        if (match >= 0) {
            // The filter retains only matching lines, so one highlight per line is sufficient.
            // This bounds formatting work even for a common one-character query such as "0".
            setFormat(static_cast<int>(match), static_cast<int>(search_.size()), format_);
        }
    }

private:
    QString search_;
    QTextCharFormat format_;
};

struct HexDumpFilterState {
    QPlainTextEdit* view = nullptr;
    HexDumpHighlighter* highlighter = nullptr;
    QString fullDump;
    std::vector<HexLineSpan> lines;
    QString lastDisplayed;
    QString lastFilter;

    void apply(const QString& query) {
        const QString filter = query.trimmed();
        if (filter == lastFilter) {
            return;
        }

        FilteredHexDump filtered = filteredHexDump(fullDump, lines, filter);
        const QString highlight = filtered.hasMatches ? filter : QString();
        const bool searchChanged = highlighter->setSearchText(highlight);
        if (filtered.text != lastDisplayed) {
            const int scrollPosition = view->verticalScrollBar()->value();
            view->setPlainText(filtered.text);
            lastDisplayed = std::move(filtered.text);
            view->verticalScrollBar()->setValue(scrollPosition);
        } else if (searchChanged) {
            highlighter->rehighlight();
        }
        lastFilter = filter;
    }
};

void addField(QTreeWidgetItem* parent, const QString& field, const QString& value) {
    new QTreeWidgetItem(parent, QStringList{field, value});
}

QString formatRdataHex(const dns::Bytes& data) {
    QString result;
    for (const uint8_t byte : data) {
        if (!result.isEmpty()) result += QLatin1Char(' ');
        result += QStringLiteral("%1").arg(byte, 2, 16, QLatin1Char('0'));
    }
    return result;
}

void addRecords(QTreeWidgetItem* section, const std::vector<dns::Record>& records) {
    for (const dns::Record& record : records) {
        const QString name = QString::fromStdString(record.name);
        const QString type = QString::fromStdString(dns::typeName(record.type));
        const QString value = QObject::tr("TTL %1s | %2")
                                  .arg(record.ttl)
                                  .arg(QString::fromStdString(record.dataFormatted));
        auto* recordItem = new QTreeWidgetItem(
            section, QStringList{name + QStringLiteral(" [") + type + QLatin1Char(']'), value});

        const std::string byteCount = std::to_string(record.rdata.size()) + " bytes";
        if (!record.rdata.empty() && record.dataFormatted == byteCount) {
            addField(recordItem, QObject::tr("Raw RDATA (hex)"), formatRdataHex(record.rdata));
        }
    }
    section->setExpanded(!records.empty());
}

void populateDecodedPacket(QTreeWidget* tree, const dns::Bytes& packet) {
    if (packet.empty()) return;

    dns::ParsedMessage message;
    if (!dns::parseMessage(packet, message)) {
        auto* decodeItem = new QTreeWidgetItem(tree, QStringList{QObject::tr("Decode status"), QString()});
        addField(decodeItem, QObject::tr("Result"),
                 QObject::tr("Packet could not be decoded. Inspect the raw dump beside it."));
        decodeItem->setExpanded(true);
        return;
    }

    auto* header = new QTreeWidgetItem(tree, QStringList{QObject::tr("DNS Header"), QString()});
    addField(header, QObject::tr("Transaction ID"),
             QStringLiteral("0x%1").arg(message.id, 4, 16, QLatin1Char('0')));
    addField(header, QObject::tr("Response (QR)"), message.isResponse ? QObject::tr("True") : QObject::tr("False"));
    addField(header, QObject::tr("Authoritative (AA)"), message.aa ? QObject::tr("True") : QObject::tr("False"));
    addField(header, QObject::tr("Truncated (TC)"), message.tc ? QObject::tr("True") : QObject::tr("False"));
    addField(header, QObject::tr("Recursion Desired (RD)"), message.rd ? QObject::tr("True") : QObject::tr("False"));
    addField(header, QObject::tr("Recursion Available (RA)"), message.ra ? QObject::tr("True") : QObject::tr("False"));
    addField(header, QObject::tr("Authenticated Data (AD)"), message.ad ? QObject::tr("True") : QObject::tr("False"));
    addField(header, QObject::tr("Checking Disabled (CD)"), message.cd ? QObject::tr("True") : QObject::tr("False"));
    if (message.isResponse) {
        addField(header, QObject::tr("Response Code"), QString::fromStdString(dns::rcodeName(message.rcode)));
    }
    header->setExpanded(true);

    auto* questions = new QTreeWidgetItem(
        tree, QStringList{QObject::tr("Questions (%1)").arg(message.questions.size()), QString()});
    for (const dns::Query& question : message.questions) {
        addField(questions, QString::fromStdString(question.name),
                 QObject::tr("%1 (Class %2)")
                     .arg(QString::fromStdString(dns::typeName(question.type)))
                     .arg(question.qclass));
    }
    questions->setExpanded(true);

    auto* answers = new QTreeWidgetItem(
        tree, QStringList{QObject::tr("Answers (%1)").arg(message.answers.size()), QString()});
    addRecords(answers, message.answers);

    auto* authorities = new QTreeWidgetItem(
        tree, QStringList{QObject::tr("Authority (%1)").arg(message.authorities.size()), QString()});
    addRecords(authorities, message.authorities);

    auto* additionals = new QTreeWidgetItem(
        tree, QStringList{QObject::tr("Additional (%1)").arg(message.additionals.size()), QString()});
    addRecords(additionals, message.additionals);
}

}  // namespace

QueryDetailsDialog::QueryDetailsDialog(const ResolveEvent& event, QWidget* parent)
    : QDialog(parent) {
    setWindowTitle(tr("DNS Query Inspector - ") + QString::fromStdString(event.queryName));
    resize(960, 620);
    setMinimumSize(720, 460);

    auto* layout = new QVBoxLayout(this);
    tabs_ = new QTabWidget(this);
    layout->addWidget(tabs_);

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close, this);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    layout->addWidget(buttons);

    populate(event);
}

void QueryDetailsDialog::populate(const ResolveEvent& event) {
    const auto localizedAction = [this](const std::string& action) {
        if (action == "Resolved") return tr("Resolved");
        if (action == "Cached") return tr("Cached");
        if (action == "Blocked") return tr("Blocked");
        if (action == "Local") return tr("Local");
        if (action == "Error") return tr("Error");
        if (action == "Bogus") return tr("Bogus");
        return QString::fromStdString(action);
    };
    const auto localizedDnssecStatus = [this](DnsSecStatus status) {
        switch (status) {
            case DnsSecStatus::Secure: return tr("Secure");
            case DnsSecStatus::Insecure: return tr("Insecure");
            case DnsSecStatus::Bogus: return tr("Bogus");
            case DnsSecStatus::Indeterminate: return tr("Indeterminate");
        }
        return tr("Unknown");
    };

    auto* summary = createTree(tabs_);
    auto* eventItem = new QTreeWidgetItem(summary, QStringList{tr("Event Summary"), QString()});
    addField(eventItem, tr("Query Name"), QString::fromStdString(event.queryName));
    addField(eventItem, tr("Query Type"), QString::fromStdString(dns::typeName(event.queryType)));
    addField(eventItem, tr("Client IP"), QString::fromStdString(event.clientIp));
    addField(eventItem, tr("Target"), QString::fromStdString(event.target));
    addField(eventItem, tr("Server Used"), QString::fromStdString(event.usedServer));
    addField(eventItem, tr("Action"), localizedAction(event.action));
    addField(eventItem, tr("Latency"), tr("%1 ms").arg(event.latencyMs));
    addField(eventItem, tr("DNSSEC Status"), localizedDnssecStatus(event.dnssec));
    addField(eventItem, tr("Query Packet"), tr("%1 bytes").arg(event.query.size()));
    addField(eventItem, tr("Response Packet"), tr("%1 bytes").arg(event.response.size()));
    if (!event.response.empty()) {
        dns::ParsedMessage response;
        if (dns::parseMessage(event.response, response) && response.isResponse) {
            addField(eventItem, tr("Response Code"), QString::fromStdString(dns::rcodeName(response.rcode)));
        }
    }
    eventItem->setExpanded(true);
    tabs_->addTab(summary, tr("Summary"));

    tabs_->addTab(createPacketPage(event.query,
                                   tr("No query packet was captured for this event."), tabs_),
                  tr("Query (%1 bytes)").arg(event.query.size()));
    tabs_->addTab(createPacketPage(event.response,
                                   tr("No response packet was captured. The query may have been dropped or failed before an upstream reply."),
                                   tabs_),
                  tr("Response (%1 bytes)").arg(event.response.size()));
}

QWidget* QueryDetailsDialog::createPacketPage(const dns::Bytes& packet,
                                               const QString& missingPacketMessage,
                                               QWidget* parent) {
    auto* splitter = new QSplitter(Qt::Horizontal, parent);
    splitter->setChildrenCollapsible(false);

    auto* decodedPane = new QWidget(splitter);
    auto* decodedLayout = new QVBoxLayout(decodedPane);
    decodedLayout->setContentsMargins(0, 0, 0, 0);
    auto* decodedFilter = new QLineEdit(decodedPane);
    decodedFilter->setObjectName(QStringLiteral("decodedFieldFilter"));
    decodedFilter->setPlaceholderText(QObject::tr("Filter decoded fields…"));
    decodedFilter->setClearButtonEnabled(true);
    auto* tree = createTree(decodedPane);
    tree->setObjectName(QStringLiteral("decodedFieldsTree"));
    decodedLayout->addWidget(decodedFilter);
    decodedLayout->addWidget(tree);
    if (packet.empty()) {
        auto* missing = new QTreeWidgetItem(tree, QStringList{QObject::tr("Packet unavailable"), QString()});
        addField(missing, QObject::tr("Details"), missingPacketMessage);
        missing->setExpanded(true);
    } else {
        populateDecodedPacket(tree, packet);
    }
    QObject::connect(decodedFilter, &QLineEdit::textChanged, tree,
                     [tree](const QString& query) { applyTreeFilter(tree, query); });

    auto* hexPane = new QWidget(splitter);
    auto* hexLayout = new QVBoxLayout(hexPane);
    hexLayout->setContentsMargins(0, 0, 0, 0);
    auto* hexFilter = new QLineEdit(hexPane);
    hexFilter->setObjectName(QStringLiteral("hexDumpFilter"));
    hexFilter->setLayoutDirection(Qt::LeftToRight);
    hexFilter->setPlaceholderText(QObject::tr("Find/filter hex, ASCII, or offset…"));
    hexFilter->setClearButtonEnabled(true);
    hexFilter->setToolTip(QObject::tr(
        "Matching lines are filtered after typing pauses; clearing restores the full dump immediately. "
        "The first match on each visible line is highlighted."));
    auto* hexView = new QPlainTextEdit(hexPane);
    hexView->setObjectName(QStringLiteral("packetHexDump"));
    hexView->setReadOnly(true);
    hexView->setLineWrapMode(QPlainTextEdit::NoWrap);
    hexView->setLayoutDirection(Qt::LeftToRight);
    QTextOption hexTextOption = hexView->document()->defaultTextOption();
    hexTextOption.setTextDirection(Qt::LeftToRight);
    hexTextOption.setAlignment(Qt::AlignLeft);
    hexView->document()->setDefaultTextOption(hexTextOption);
    hexView->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    const QString fullHexDump = formatHexDump(packet);
    hexView->setPlainText(fullHexDump);
    auto* highlighter = new HexDumpHighlighter(hexView->document(), hexView->palette());
    auto filterState = std::make_shared<HexDumpFilterState>();
    filterState->view = hexView;
    filterState->highlighter = highlighter;
    filterState->fullDump = fullHexDump;
    filterState->lines = indexHexDumpLines(fullHexDump);
    filterState->lastDisplayed = fullHexDump;

    hexLayout->addWidget(hexFilter);
    hexLayout->addWidget(hexView);
    auto* filterTimer = new QTimer(hexPane);
    filterTimer->setSingleShot(true);
    filterTimer->setInterval(100);
    QObject::connect(filterTimer, &QTimer::timeout, hexFilter,
                     [filterState, hexFilter] { filterState->apply(hexFilter->text()); });
    QObject::connect(hexFilter, &QLineEdit::textChanged, filterTimer,
                     [filterState, filterTimer](const QString& query) {
                         if (query.trimmed().isEmpty()) {
                             filterTimer->stop();
                             filterState->apply(query);
                         } else {
                             filterTimer->start();
                         }
                     });
    splitter->addWidget(decodedPane);
    splitter->addWidget(hexPane);

    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);
    return splitter;
}

QString QueryDetailsDialog::formatHexDump(const dns::Bytes& data) {
    if (data.empty()) {
        return QObject::tr("(empty packet)");
    }

    QString out;
    for (size_t i = 0; i < data.size(); i += 16) {
        out += QStringLiteral("%1  ").arg(i, 4, 16, QLatin1Char('0'));
        QString ascii;
        for (size_t j = 0; j < 16; ++j) {
            if (i + j < data.size()) {
                const uint8_t byte = data[i + j];
                out += QStringLiteral("%1 ").arg(byte, 2, 16, QLatin1Char('0'));
                ascii += (byte >= 32 && byte < 127) ? QChar(byte) : QLatin1Char('.');
            } else {
                out += QStringLiteral("   ");
            }
            if (j == 7) out += QLatin1Char(' ');
        }
        out += QStringLiteral(" |%1|\n").arg(ascii);
    }
    return out;
}
