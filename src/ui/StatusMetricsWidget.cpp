#include "ui/StatusMetricsWidget.h"

#include <QHBoxLayout>
#include <QLabel>
#include <QResizeEvent>
#include <QSizePolicy>

StatusMetricsWidget::StatusMetricsWidget(QWidget* parent) : QWidget(parent) {
    setObjectName(QStringLiteral("statusMetricsWidget"));
    setMinimumWidth(0);
    setMaximumWidth(520);
    setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Preferred);

    auto* layout = new QHBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    auto* metricLabel = new QLabel(this);
    metricLabel->setObjectName(QStringLiteral("footerMetricsText"));
    metricLabel->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    metricLabel->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    metricLabel->setStyleSheet(QStringLiteral("color: #475569; padding: 0 8px;"));
    layout->addWidget(metricLabel);
    label_ = metricLabel;

    setAccessibleName(tr("Live query metrics"));
    setMetrics(0, 0, 0, 0.0);
}

QSize StatusMetricsWidget::sizeHint() const {
    // The label's ignored horizontal policy lets it shrink, but the status
    // bar still needs a nonzero preferred width for the permanent widget.
    return {maximumWidth(), QWidget::sizeHint().height()};
}

void StatusMetricsWidget::setMetrics(quint64 totalQueries, quint64 blockedQueries,
                                     quint64 queriesPerSecond, double cacheHitRatePercent) {
    const QString total = QString::number(totalQueries);
    const QString blocked = QString::number(blockedQueries);
    const QString qps = QString::number(queriesPerSecond);
    const QString cacheHit = QString::number(cacheHitRatePercent, 'f', 1);
    fullText_ = tr("Queries: %1   Blocked: %2   QPS: %3   Cache hit: %4%")
                    .arg(total, blocked, qps, cacheHit);
    compactText_ = tr("Q %1   B %2   %3/s   C %4%")
                       .arg(total, blocked, qps, cacheHit);
    setToolTip(fullText_);
    setAccessibleDescription(fullText_);
    updateDisplay();
}

QString StatusMetricsWidget::displayText() const {
    return label_->text();
}

bool StatusMetricsWidget::isCompact() const {
    return compact_;
}

void StatusMetricsWidget::resizeEvent(QResizeEvent* event) {
    QWidget::resizeEvent(event);
    updateDisplay();
}

void StatusMetricsWidget::updateDisplay() {
    const bool useCompact = width() < 440;
    compact_ = useCompact;
    const QString display = compact_ ? compactText_ : fullText_;
    if (label_->text() != display) label_->setText(display);
}
