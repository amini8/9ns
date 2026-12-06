#include "ui/PublicResolversDialog.h"

#include <algorithm>
#include <cstdint>
#include <functional>
#include <string>
#include <stdexcept>
#include <utility>
#include <vector>

#include <QCheckBox>
#include <QClipboard>
#include <QColor>
#include <QComboBox>
#include <QByteArray>
#include <QFont>
#include <QFormLayout>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QIcon>
#include <QInputDialog>
#include <QItemSelectionModel>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QMetaObject>
#include <QProgressBar>
#include <QPushButton>
#include <QRunnable>
#include <QSignalBlocker>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QTextDocument>
#include <QVBoxLayout>

#include "ui/Donate.h"
#include "ui/PublicResolverImport.h"
#include "ui/ResolverJobs.h"

namespace {

QString qstr(const std::string& s) {
    return QString::fromStdString(s);
}

// Wraps untrusted text so a tooltip shows it literally: convertFromPlainText
// escapes the content and the <qt> wrapper forces rich-text rendering of that
// escaped form (an unwrapped escape would show entities when Qt classifies the
// tooltip as plain text).
QString literalToolTip(const QString& text) {
    return QStringLiteral("<qt>%1</qt>").arg(Qt::convertFromPlainText(text));
}

class LatencyTableWidgetItem final : public QTableWidgetItem {
public:
    LatencyTableWidgetItem() { setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable); }
    explicit LatencyTableWidgetItem(const QString& text) : QTableWidgetItem(text) {
        setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable);
    }

    bool operator<(const QTableWidgetItem& other) const override {
        bool thisIsLatency = false;
        bool otherIsLatency = false;
        const qlonglong thisLatency =
            text().section(QLatin1Char(' '), 0, 0).toLongLong(&thisIsLatency);
        const qlonglong otherLatency =
            other.text().section(QLatin1Char(' '), 0, 0).toLongLong(&otherIsLatency);
        if (thisIsLatency != otherIsLatency) return thisIsLatency;
        if (thisIsLatency) return thisLatency < otherLatency;
        return QTableWidgetItem::operator<(other);
    }
};

struct LatencyStyle {
    QColor foreground;
    QColor background;
    QString range;
};

LatencyStyle latencyStyle(uint32_t rttMs) {
    if (rttMs < 50) {
        return {QColor(0, 102, 51), QColor(220, 252, 231), QStringLiteral("<50 ms")};
    }
    if (rttMs < 150) {
        return {QColor(146, 64, 14), QColor(254, 243, 199), QStringLiteral("50–149 ms")};
    }
    return {QColor(153, 27, 27), QColor(254, 226, 226), QStringLiteral("≥150 ms")};
}

// Runs one unit of background work on a pool thread. The work posts its result
// through a queued, context-bound call; the dialog's pool drains in its
// destructor, so that call is never made against a destroyed receiver.
class WorkRunnable : public QRunnable {
public:
    explicit WorkRunnable(std::function<void()> work) : work_(std::move(work)) {}

    void run() override { work_(); }

private:
    std::function<void()> work_;
};

}  // namespace

PublicResolversDialog::PublicResolversDialog(Config& config, Services services, QWidget* parent)
    : QDialog(parent), config_(config), services_(std::move(services)) {
    if (!services_.load || !services_.probe) throw std::invalid_argument("PublicResolversDialog requires a loader and probe");
    if (!services_.notice) services_.notice = [this](const QString& title, const QString& message, bool warning) {
        // Resolver names and parse errors in the message are untrusted; show
        // them literally instead of letting Qt interpret rich text.
        QMessageBox box(warning ? QMessageBox::Warning : QMessageBox::Information,
                        title, message, QMessageBox::Ok, this);
        box.setTextFormat(Qt::PlainText);
        box.exec();
    };
    if (!services_.poolName) services_.poolName = [this](QString& name) {
        bool ok = false;
        name = QInputDialog::getText(this, tr("Create DNS Server Pool"), tr("Enter a name for the new pool:"),
                                     QLineEdit::Normal, QStringLiteral("Fast-Public-Pool"), &ok);
        return ok;
    };
    loadPool_.setMaxThreadCount(1);
    jobs_ = new ResolverJobs(services_.probe, this);
    connect(jobs_, &ResolverJobs::pingFinished, this, &PublicResolversDialog::onPingFinished);
    buildUi();
    loadData(false);
}

PublicResolversDialog::~PublicResolversDialog() = default;

void PublicResolversDialog::done(int result) {
    // Invalidate every outstanding request and drop queued deliveries. In-flight
    // network calls are not interrupted; their late results fail the guards.
    ++loadGeneration_;
    ++pingGeneration_;
    jobs_->cancelAll();
    loadPool_.clear();
    unsetCursor();
    refreshBtn_->setEnabled(true);
    QDialog::done(result);
}

void PublicResolversDialog::buildUi() {
    setWindowTitle(tr("Public Resolvers & Relays Browser"));
    setWindowIcon(QIcon(QStringLiteral(":/icons/9ns-mark.svg")));
    resize(980, 640);

    auto* mainLayout = new QVBoxLayout(this);

    // Top Header Banner with SVG Logo
    auto* bannerCard = new QWidget(this);
    bannerCard->setStyleSheet(QStringLiteral("background: #f0f4f8; border-radius: 6px; padding: 4px;"));
    auto* bannerLayout = new QHBoxLayout(bannerCard);

    auto* logoLabel = new QLabel(bannerCard);
    logoLabel->setPixmap(QIcon(QStringLiteral(":/icons/9ns-mark.svg")).pixmap(44, 44));
    logoLabel->setFixedSize(44, 44);

    auto* banner = new QLabel(
        tr("<b>Public DNS Resolvers & Anonymized Relays</b><br>"
           "<span style='color: #555;'>Loaded directly from official repositories: "
           "<code>public-resolvers.md</code> &amp; <code>relays.md</code>. "
           "Click anywhere in a row (or use its checkbox) to select it. Use Ctrl/Shift-click for multiple rows, "
           "then benchmark, import, or create a pool.</span>"),
        bannerCard);
    banner->setWordWrap(true);
    bannerLayout->addWidget(logoLabel);
    bannerLayout->addWidget(banner, 1);
    mainLayout->addWidget(bannerCard);

    // Filter Bar
    auto* filterRow = new QHBoxLayout();

    filterRow->addWidget(new QLabel(tr("Search:"), this));
    searchEdit_ = new QLineEdit(this);
    searchEdit_->setPlaceholderText(tr("Search by name, location or description..."));
    searchEdit_->setClearButtonEnabled(true);
    connect(searchEdit_, &QLineEdit::textChanged, this, &PublicResolversDialog::onFilterChanged);
    filterRow->addWidget(searchEdit_, 2);

    filterRow->addWidget(new QLabel(tr("Protocol:"), this));
    protocolCombo_ = new QComboBox(this);
    protocolCombo_->setObjectName(QStringLiteral("protocolFilter"));
    protocolCombo_->addItem(tr("All Protocols"), QString());
    for (const auto protocol : {DnsStamp::Protocol::DoH, DnsStamp::Protocol::DnsCrypt,
                               DnsStamp::Protocol::AnonymizedRelay, DnsStamp::Protocol::DoQ,
                               DnsStamp::Protocol::Odoh, DnsStamp::Protocol::OdohRelay}) {
        const QString label = QString::fromLatin1(resolvers::protocolName(protocol));
        protocolCombo_->addItem(label, label);
    }
    connect(protocolCombo_, QOverload<int>::of(&QComboBox::currentIndexChanged), this, &PublicResolversDialog::onFilterChanged);
    filterRow->addWidget(protocolCombo_, 1);

    dnssecCheck_ = new QCheckBox(tr("DNSSEC"), this);
    connect(dnssecCheck_, &QCheckBox::toggled, this, &PublicResolversDialog::onFilterChanged);
    filterRow->addWidget(dnssecCheck_);

    noLogCheck_ = new QCheckBox(tr("No Logs"), this);
    connect(noLogCheck_, &QCheckBox::toggled, this, &PublicResolversDialog::onFilterChanged);
    filterRow->addWidget(noLogCheck_);

    noFilterCheck_ = new QCheckBox(tr("No Filter"), this);
    connect(noFilterCheck_, &QCheckBox::toggled, this, &PublicResolversDialog::onFilterChanged);
    filterRow->addWidget(noFilterCheck_);

    refreshBtn_ = new QPushButton(tr("Refresh from Web"), this);
    connect(refreshBtn_, &QPushButton::clicked, this, &PublicResolversDialog::onRefreshFromWeb);
    filterRow->addWidget(refreshBtn_);

    auto* importFileBtn = new QPushButton(tr("Import from File…"), this);
    importFileBtn->setObjectName(QStringLiteral("importResolverFileButton"));
    connect(importFileBtn, &QPushButton::clicked, this, &PublicResolversDialog::onImportFromFile);
    filterRow->addWidget(importFileBtn);

    mainLayout->addLayout(filterRow);

    // Table
    table_ = new QTableWidget(this);
    table_->setObjectName(QStringLiteral("resolversTable"));
    table_->setColumnCount(7);
    table_->setHorizontalHeaderLabels({
        tr("Name"), tr("Protocol"), tr("DNSSEC"), tr("No Logs"), tr("No Filter"), tr("Latency"), tr("Description")
    });
    table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(5, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(6, QHeaderView::Stretch);
    table_->horizontalHeader()->setSortIndicator(5, Qt::AscendingOrder);
    table_->horizontalHeaderItem(5)->setToolTip(QStringLiteral(
        "<qt><span style='color:#006633'>●</span> &lt;50 ms&nbsp;&nbsp;"
        "<span style='color:#92400E'>●</span> 50–149 ms&nbsp;&nbsp;"
        "<span style='color:#991B1B'>●</span> ≥150 ms</qt>"));
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setSelectionMode(QAbstractItemView::ExtendedSelection);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->setAlternatingRowColors(true);
    table_->setAccessibleName(tr("Public resolvers and relays"));
    table_->setAccessibleDescription(
        tr("Each complete row is selectable. Use Ctrl or Shift with clicks to select multiple rows; the name checkbox mirrors selection."));
    table_->setStyleSheet(QStringLiteral(
        "QTableWidget::item:hover { background-color: #edf4fa; }"
        "QTableWidget::item:selected { background-color: #cfe6f7; color: #17324d; }"));
    table_->setSortingEnabled(false);
    connect(table_, &QTableWidget::itemSelectionChanged, this, &PublicResolversDialog::onSelectionChanged);
    connect(table_, &QTableWidget::itemChanged, this, [this](QTableWidgetItem* item) {
        if (item->column() != 0) return;
        const auto command = item->checkState() == Qt::Checked ? QItemSelectionModel::Select
                                                               : QItemSelectionModel::Deselect;
        table_->selectionModel()->select(table_->indexFromItem(item), command | QItemSelectionModel::Rows);
    });
    mainLayout->addWidget(table_);

    // Progress Bar (hidden by default)
    progressBar_ = new QProgressBar(this);
    progressBar_->setVisible(false);
    progressBar_->setTextVisible(true);
    mainLayout->addWidget(progressBar_);

    // Bottom Bar (Status & Action buttons)
    auto* bottomRow = new QHBoxLayout();
    statusLabel_ = new QLabel(this);
    statusLabel_->setStyleSheet(QStringLiteral("color: #666; font-size: 12px;"));
    bottomRow->addWidget(statusLabel_, 1);

    pingBtn_ = new QPushButton(tr("Test Latency (Ping)"), this);
    pingBtn_->setEnabled(false);
    connect(pingBtn_, &QPushButton::clicked, this, &PublicResolversDialog::onPingSelected);
    bottomRow->addWidget(pingBtn_);

    copyStampBtn_ = new QPushButton(tr("Copy Stamp"), this);
    copyStampBtn_->setEnabled(false);
    connect(copyStampBtn_, &QPushButton::clicked, this, &PublicResolversDialog::onCopyStamp);
    bottomRow->addWidget(copyStampBtn_);

    addServersBtn_ = new QPushButton(tr("Add to My Servers"), this);
    addServersBtn_->setEnabled(false);
    addServersBtn_->setStyleSheet(QStringLiteral("font-weight: bold;"));
    connect(addServersBtn_, &QPushButton::clicked, this, &PublicResolversDialog::onAddSelectedToServers);
    bottomRow->addWidget(addServersBtn_);

    createPoolBtn_ = new QPushButton(tr("Create Pool from Selection..."), this);
    createPoolBtn_->setEnabled(false);
    connect(createPoolBtn_, &QPushButton::clicked, this, &PublicResolversDialog::onCreatePoolFromSelected);
    bottomRow->addWidget(createPoolBtn_);

    auto* donateBtn = new QPushButton(tr("Donate"), this);
    donateBtn->setToolTip(tr("Support 9NS development with a Bitcoin donation"));
    connect(donateBtn, &QPushButton::clicked, this, [this] { Donate::showDialog(this); });
    bottomRow->addWidget(donateBtn);

    auto* closeBtn = new QPushButton(tr("Close"), this);
    connect(closeBtn, &QPushButton::clicked, this, &QDialog::accept);
    bottomRow->addWidget(closeBtn);

    mainLayout->addLayout(bottomRow);
}

void PublicResolversDialog::loadData(bool forceRefresh) {
    statusLabel_->setText(tr("Downloading & parsing resolvers from GitHub..."));
    refreshBtn_->setEnabled(false);
    // Widget-local cursor: it disappears with this dialog and cannot leak into
    // the rest of the application like an override cursor can.
    setCursor(Qt::WaitCursor);
    const quint64 generation = ++loadGeneration_;

    loadPool_.start(new WorkRunnable([this, forceRefresh, generation]() {
        std::string err;
        auto items = services_.load(forceRefresh, err);
        QMetaObject::invokeMethod(
            this,
            [this, generation, items = std::move(items), err]() mutable {
                onLoadFinished(generation, std::move(items), err);
            },
            Qt::QueuedConnection);
    }));
}

void PublicResolversDialog::onLoadFinished(quint64 generation, std::vector<PublicDnsItem> items, const std::string& error) {
    if (generation != loadGeneration_) {
        return;  // superseded by a newer load
    }
    unsetCursor();
    refreshBtn_->setEnabled(true);
    if (items.empty()) {
        services_.notice(tr("Download Error"), tr("Failed to load public resolvers:\n%1").arg(qstr(error)), true);
        statusLabel_->setText(tr("Error loading public resolvers"));
        return;
    }
    // New data invalidates the identity of every pinged item.
    ++pingGeneration_;
    jobs_->cancelAll();
    progressTotal_ = 0;
    progressDone_ = 0;
    progressBar_->setVisible(false);
    for (auto& item : items) {
        DnsStamp stamp;
        std::string parseError;
        item.protocol = parseStamp(item.stamp, stamp, parseError) ? resolvers::protocolName(stamp.protocol) : "Invalid";
    }
    table_->clearSelection();
    allItems_ = std::move(items);
    onFilterChanged();
}

void PublicResolversDialog::onRefreshFromWeb() {
    loadData(true);
}

void PublicResolversDialog::onImportFromFile() {
    const QString path = QFileDialog::getOpenFileName(
        this, tr("Public Resolvers & Relays Browser"), QString(),
        tr("Resolver lists (*.md *.markdown *.csv *.txt);;All files (*)"));
    if (path.isEmpty()) return;

    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        services_.notice(tr("Public Resolvers & Relays Browser"), file.errorString(), true);
        return;
    }
    std::string content;
    std::string error;
    resolvers::ListErrorCode errorCode = resolvers::ListErrorCode::None;
    const auto localizedError = [this](
        resolvers::ListErrorCode code, const std::string& detail) {
        switch (code) {
        case resolvers::ListErrorCode::SizeLimitExceeded:
            return tr("The selected file exceeds the 8 MiB size limit.");
        case resolvers::ListErrorCode::EmptyInput:
            return tr("The selected file is empty.");
        case resolvers::ListErrorCode::ReadFailed: {
            const QString summary = tr("The selected file could not be read.");
            const QString rawDetail = qstr(detail);
            if (rawDetail.isEmpty()) return summary;
            return summary + QStringLiteral("\n") + rawDetail;
        }
        case resolvers::ListErrorCode::ReadMadeNoProgress:
            return tr("The selected file could not be read.");
        case resolvers::ListErrorCode::CsvUnterminatedQuotedField:
            return tr("The CSV file contains an unterminated quoted field.");
        case resolvers::ListErrorCode::NoEntries:
            return tr("No resolver or relay entries were found in the selected file.");
        case resolvers::ListErrorCode::UnsupportedFileType:
            return tr("Choose a Markdown (.md or .markdown), CSV (.csv), or TXT (.txt) file.");
        case resolvers::ListErrorCode::None:
            break;
        }
        return qstr(detail);
    };
    if (!resolvers::readBounded([&file](std::string& chunk, bool& eof, std::string& readError) {
            const QByteArray bytes = file.read(65536);
            if (file.error() != QFile::NoError) {
                readError = file.errorString().toStdString();
                return false;
            }
            chunk.assign(bytes.constData(), static_cast<size_t>(bytes.size()));
            eof = file.atEnd();
            return true;
        }, content, error, &errorCode)) {
        services_.notice(tr("Public Resolvers & Relays Browser"),
                         localizedError(errorCode, error), true);
        return;
    }

    auto items = resolvers::parseUserFile(
        content, QFileInfo(path).suffix().toStdString(), error, &errorCode);
    if (items.empty()) {
        services_.notice(tr("Public Resolvers & Relays Browser"),
                         localizedError(errorCode, error), true);
        return;
    }
    ++loadGeneration_;
    ++pingGeneration_;
    jobs_->cancelAll();
    progressTotal_ = 0;
    progressDone_ = 0;
    progressBar_->setVisible(false);
    unsetCursor();
    refreshBtn_->setEnabled(true);
    table_->clearSelection();
    allItems_ = std::move(items);
    searchEdit_->clear();
    protocolCombo_->setCurrentIndex(0);
    dnssecCheck_->setChecked(false);
    noLogCheck_->setChecked(false);
    noFilterCheck_->setChecked(false);
    onFilterChanged();
}

void PublicResolversDialog::onFilterChanged() {
    filteredIndices_.clear();
    const QString query = searchEdit_->text().trimmed().toLower();
    const QString protocol = protocolCombo_->currentData().toString();
    const bool reqDnssec = dnssecCheck_->isChecked();
    const bool reqNoLog = noLogCheck_->isChecked();
    const bool reqNoFilter = noFilterCheck_->isChecked();

    for (size_t i = 0; i < allItems_.size(); ++i) {
        const auto& item = allItems_[i];

        // Protocol filter
        if (!protocol.isEmpty() && qstr(item.protocol) != protocol) continue;

        // Capabilities
        if (reqDnssec && !item.dnssec) continue;
        if (reqNoLog && !item.noLog) continue;
        if (reqNoFilter && !item.noFilter) continue;

        // Search text
        if (!query.isEmpty()) {
            const QString name = qstr(item.name).toLower();
            const QString desc = qstr(item.description).toLower();
            const QString proto = qstr(item.protocol).toLower();
            if (!name.contains(query) && !desc.contains(query) && !proto.contains(query)) {
                continue;
            }
        }

        filteredIndices_.push_back(static_cast<int>(i));
    }

    populateTable();
}

void PublicResolversDialog::populateTable() {
    auto selected = selectedItemIndices();
    std::sort(selected.begin(), selected.end());
    const QSignalBlocker blocker(table_);
    table_->clearSelection();
    table_->setSortingEnabled(false);
    table_->setRowCount(static_cast<int>(filteredIndices_.size()));
    for (int row = 0; row < static_cast<int>(filteredIndices_.size()); ++row) {
        const int itemIdx = filteredIndices_[row];
        const auto& item = allItems_[itemIdx];

        auto* nameItem = new QTableWidgetItem(qstr(item.name));
        nameItem->setData(Qt::UserRole, itemIdx);
        nameItem->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable | Qt::ItemIsUserCheckable);
        nameItem->setCheckState(Qt::Unchecked);
        QFont f = nameItem->font();
        f.setBold(true);
        nameItem->setFont(f);
        table_->setItem(row, 0, nameItem);
        auto* protoItem = new QTableWidgetItem(qstr(item.protocol));
        protoItem->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable);
        if (item.protocol == "DoH") {
            protoItem->setForeground(QColor(0, 102, 204));
        } else if (item.protocol == "DNSCrypt") {
            protoItem->setForeground(QColor(0, 153, 76));
        } else {
            protoItem->setForeground(QColor(153, 51, 204));
        }
        table_->setItem(row, 1, protoItem);

        auto* dnssecItem = new QTableWidgetItem(item.dnssec ? tr("Yes") : QStringLiteral("-"));
        auto* noLogItem = new QTableWidgetItem(item.noLog ? tr("Yes") : QStringLiteral("-"));
        auto* noFilterItem = new QTableWidgetItem(item.noFilter ? tr("Yes") : QStringLiteral("-"));
        for (auto* cell : {dnssecItem, noLogItem, noFilterItem}) {
            cell->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable);
        }
        table_->setItem(row, 2, dnssecItem);
        table_->setItem(row, 3, noLogItem);
        table_->setItem(row, 4, noFilterItem);

        auto* latencyItem = new LatencyTableWidgetItem(QStringLiteral("-"));
        latencyItem->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable);
        latencyItem->setTextAlignment(Qt::AlignCenter);
        table_->setItem(row, 5, latencyItem);

        auto* descItem = new QTableWidgetItem(qstr(item.description));
        descItem->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable);
        descItem->setToolTip(literalToolTip(qstr(item.stamp)));
        table_->setItem(row, 6, descItem);
    }

    table_->setSortingEnabled(true);
    QItemSelection visibleSelection;
    for (int row = 0; row < table_->rowCount(); ++row) {
        auto* nameItem = table_->item(row, 0);
        if (!nameItem ||
            !std::binary_search(selected.begin(), selected.end(), nameItem->data(Qt::UserRole).toInt())) {
            continue;
        }
        const auto index = table_->indexFromItem(nameItem);
        visibleSelection.select(index, index);
    }
    table_->selectionModel()->select(visibleSelection, QItemSelectionModel::Select | QItemSelectionModel::Rows);
    statusLabel_->setText(
        tr("Showing %1 of %2 items (Total: %3 public resolvers, %4 relays)")
            .arg(filteredIndices_.size())
            .arg(allItems_.size())
            .arg(std::count_if(allItems_.begin(), allItems_.end(), [](const auto& it){ return it.protocol != "Relay" && it.protocol != "ODoH Relay" && it.protocol != "Invalid"; }))
            .arg(std::count_if(allItems_.begin(), allItems_.end(), [](const auto& it){ return it.protocol == "Relay" || it.protocol == "ODoH Relay"; })));

    onSelectionChanged();
}

std::vector<int> PublicResolversDialog::selectedItemIndices() const {
    std::vector<int> result;
    const auto selectedRanges = table_->selectedRanges();
    for (const auto& range : selectedRanges) {
        for (int r = range.topRow(); r <= range.bottomRow(); ++r) {
            if (auto* item = table_->item(r, 0)) {
                result.push_back(item->data(Qt::UserRole).toInt());
            }
        }
    }
    return result;
}

int PublicResolversDialog::rowForItem(int itemIndex) const {
    if (itemIndex < 0 || itemIndex >= static_cast<int>(allItems_.size())) return -1;
    for (int row = 0; row < table_->rowCount(); ++row) {
        const auto* nameItem = table_->item(row, 0);
        if (nameItem && nameItem->data(Qt::UserRole).toInt() == itemIndex) return row;
    }
    return -1;
}

void PublicResolversDialog::onSelectionChanged() {
    const QSignalBlocker blocker(table_);
    for (int row = 0; row < table_->rowCount(); ++row) {
        if (auto* name = table_->item(row, 0)) {
            const auto state = name->isSelected() ? Qt::Checked : Qt::Unchecked;
            if (name->checkState() != state) name->setCheckState(state);
        }
    }
    const auto indices = selectedItemIndices();
    const bool hasSel = !indices.empty();
    pingBtn_->setEnabled(hasSel);
    copyStampBtn_->setEnabled(indices.size() == 1);
    addServersBtn_->setEnabled(hasSel);
    createPoolBtn_->setEnabled(indices.size() >= 2);
}

void PublicResolversDialog::onCopyStamp() {
    const auto indices = selectedItemIndices();
    if (indices.size() == 1 && indices[0] < static_cast<int>(allItems_.size())) {
        QGuiApplication::clipboard()->setText(qstr(allItems_[indices[0]].stamp));
    }
}

void PublicResolversDialog::onPingSelected() {
    const auto indices = selectedItemIndices();
    if (indices.empty()) {
        return;
    }

    // A new run supersedes any previous one.
    ++pingGeneration_;
    jobs_->cancelAll();

    progressTotal_ = static_cast<int>(indices.size());
    progressDone_ = 0;
    progressBar_->setVisible(true);
    progressBar_->setRange(0, progressTotal_);
    progressBar_->setValue(0);
    pingBtn_->setEnabled(false);

    for (int idx : indices) {
        if (idx < 0 || idx >= static_cast<int>(allItems_.size())) {
            continue;
        }
        const auto& item = allItems_[idx];
        UpstreamConfig cfg;
        std::string error;
        if (!resolvers::resolverCandidate(item, cfg, error)) {
            // Relays are never queried directly; they get no latency number.
            const int row = rowForItem(idx);
            if (row >= 0) {
                auto* latItem = table_->item(row, 5);
                if (!latItem) {
                    latItem = new LatencyTableWidgetItem();
                    table_->setItem(row, 5, latItem);
                }
                latItem->setText(tr("Not a resolver"));
                latItem->setToolTip(literalToolTip(qstr(error)));
                latItem->setForeground(Qt::gray);
            }
            ++progressDone_;
        } else {
            jobs_->startPing(cfg, pingGeneration_, idx);
        }
    }

    progressBar_->setValue(progressDone_);
    if (progressDone_ >= progressTotal_) {
        progressBar_->setVisible(false);
        pingBtn_->setEnabled(true);
    }
}

void PublicResolversDialog::onPingFinished(const PingResult& result) {
    if (result.generation != pingGeneration_) {
        return;  // refreshed, superseded or closed since the ping was issued
    }

    // Sorting and filtering move rows; the catalog index is stable until the
    // generation changes, even when multiple entries share a name or stamp.
    const int row = rowForItem(result.requestId);
    if (row >= 0) {
        auto* latItem = table_->item(row, 5);
        if (!latItem) {
            latItem = new LatencyTableWidgetItem();
            table_->setItem(row, 5, latItem);
        }
        if (result.ok) {
            const auto style = latencyStyle(result.rttMs);
            latItem->setText(QStringLiteral("%1 ms").arg(result.rttMs));
            latItem->setForeground(style.foreground);
            latItem->setBackground(style.background);
            latItem->setToolTip(QStringLiteral("%1 ms — %2").arg(result.rttMs).arg(style.range));
        } else {
            latItem->setText(result.error.isEmpty() ? tr("Timeout") : result.error);
            latItem->setForeground(QColor(153, 27, 27));
            latItem->setBackground(QColor(254, 226, 226));
            latItem->setToolTip(literalToolTip(result.error.isEmpty() ? tr("Timeout") : result.error));
        }
    }

    if (progressTotal_ > 0) {
        ++progressDone_;
        progressBar_->setValue(progressDone_);
        if (progressDone_ >= progressTotal_) {
            progressBar_->setVisible(false);
            pingBtn_->setEnabled(true);
        }
    }
}

void PublicResolversDialog::onAddSelectedToServers() {
    std::vector<PublicDnsItem> selection;
    for (int index : selectedItemIndices()) selection.push_back(allItems_[index]);
    if (selection.empty()) return;
    Config candidate;
    std::string error;
    if (!resolvers::importCandidate(config_, selection, std::nullopt, candidate, error)) {
        services_.notice(tr("Cannot Add Servers"), qstr(error), true);
        return;
    }
    const auto added = candidate.upstreams.size() - config_.upstreams.size();
    config_ = std::move(candidate);
    emit configurationModified();
    services_.notice(tr("Servers Added"), tr("Added %1 public server(s).").arg(added), false);
}

void PublicResolversDialog::onCreatePoolFromSelected() {
    std::vector<PublicDnsItem> selection;
    for (int index : selectedItemIndices()) selection.push_back(allItems_[index]);
    if (selection.size() < 2) {
        services_.notice(tr("Create Pool"), tr("Please select at least 2 distinct resolvers to create a pool."), true);
        return;
    }
    QString poolName;
    if (!services_.poolName(poolName)) return;
    Config candidate;
    std::string error;
    if (!resolvers::importCandidate(config_, selection, poolName.toStdString(), candidate, error)) {
        services_.notice(tr("Cannot Create Pool"), qstr(error), true);
        return;
    }
    const auto members = candidate.pools.back().servers.size();
    config_ = std::move(candidate);
    emit configurationModified();
    services_.notice(tr("Pool Created"), tr("Pool '%1' created with %2 servers and 'fastest' strategy.")
                         .arg(poolName.trimmed()).arg(members), false);
}
