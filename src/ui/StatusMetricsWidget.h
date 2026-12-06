#pragma once

#include <QCoreApplication>
#include <QWidget>

class QLabel;
class QResizeEvent;


class StatusMetricsWidget final : public QWidget {
    Q_DECLARE_TR_FUNCTIONS(StatusMetricsWidget)

public:
    explicit StatusMetricsWidget(QWidget* parent = nullptr);
    QSize sizeHint() const override;

    void setMetrics(quint64 totalQueries, quint64 blockedQueries, quint64 queriesPerSecond,
                    double cacheHitRatePercent);
    QString displayText() const;
    bool isCompact() const;

protected:
    void resizeEvent(QResizeEvent* event) override;

private:
    void updateDisplay();

    QLabel* label_ = nullptr;
    QString fullText_;
    QString compactText_;
    bool compact_ = false;
};
