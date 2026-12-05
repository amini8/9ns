#pragma once

#include <QList>
#include <QPair>
#include <QString>
#include <Qt>

class QTranslator;

class Localization final {
public:
    static QList<QPair<QString, QString>> languages();
    static bool isSupportedLanguage(const QString& code);
    static QString preferredLanguage();
    static bool setPreferredLanguage(const QString& code);
    static bool loadTranslator(const QString& code, QTranslator& translator);
    static Qt::LayoutDirection layoutDirection(const QString& code);
};
