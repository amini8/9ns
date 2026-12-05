#include "ui/Localization.h"

#include <QCoreApplication>
#include <QSettings>
#include <QTranslator>

#include <array>

namespace {

struct Language {
    const char* code;
};

constexpr std::array<Language, 14> kLanguages{{
    {"en"}, {"de"}, {"ar"}, {"fa"}, {"zh_CN"}, {"ko"}, {"ja"},
    {"es"}, {"ru"}, {"hi"}, {"ms"}, {"hy"}, {"tr"}, {"fr"},
}};

constexpr char kOrganization[] = "9NS";
constexpr char kApplication[] = "9NS";
constexpr char kLanguageSetting[] = "ui/language";

}  // namespace

QList<QPair<QString, QString>> Localization::languages() {
    QList<QPair<QString, QString>> result;
    result.reserve(static_cast<qsizetype>(kLanguages.size()));
    for (const auto& language : kLanguages) {
        const QString code = QString::fromLatin1(language.code);
        QString name;
        if (code == QLatin1String("en")) name = QCoreApplication::translate("Localization", "English");
        else if (code == QLatin1String("de")) name = QCoreApplication::translate("Localization", "German");
        else if (code == QLatin1String("ar")) name = QCoreApplication::translate("Localization", "Arabic");
        else if (code == QLatin1String("fa")) name = QCoreApplication::translate("Localization", "Persian");
        else if (code == QLatin1String("zh_CN")) name = QCoreApplication::translate("Localization", "Chinese (Simplified)");
        else if (code == QLatin1String("ko")) name = QCoreApplication::translate("Localization", "Korean");
        else if (code == QLatin1String("ja")) name = QCoreApplication::translate("Localization", "Japanese");
        else if (code == QLatin1String("es")) name = QCoreApplication::translate("Localization", "Spanish");
        else if (code == QLatin1String("ru")) name = QCoreApplication::translate("Localization", "Russian");
        else if (code == QLatin1String("hi")) name = QCoreApplication::translate("Localization", "Hindi");
        else if (code == QLatin1String("ms")) name = QCoreApplication::translate("Localization", "Malay");
        else if (code == QLatin1String("hy")) name = QCoreApplication::translate("Localization", "Armenian");
        else if (code == QLatin1String("tr")) name = QCoreApplication::translate("Localization", "Turkish");
        else name = QCoreApplication::translate("Localization", "French");
        result.append({code, name});
    }
    return result;
}

bool Localization::isSupportedLanguage(const QString& code) {
    for (const auto& language : kLanguages) {
        if (code == QLatin1String(language.code)) return true;
    }
    return false;
}

QString Localization::preferredLanguage() {
    QSettings settings(QString::fromLatin1(kOrganization), QString::fromLatin1(kApplication));
    const QString code = settings.value(QString::fromLatin1(kLanguageSetting), QStringLiteral("en")).toString();
    return isSupportedLanguage(code) ? code : QStringLiteral("en");
}

bool Localization::setPreferredLanguage(const QString& code) {
    if (!isSupportedLanguage(code)) return false;

    QSettings settings(QString::fromLatin1(kOrganization), QString::fromLatin1(kApplication));
    settings.setValue(QString::fromLatin1(kLanguageSetting), code);
    settings.sync();
    return settings.status() == QSettings::NoError;
}

bool Localization::loadTranslator(const QString& code, QTranslator& translator) {
    if (!isSupportedLanguage(code)) return false;
    if (code == QLatin1String("en")) return true;
    return translator.load(QStringLiteral(":/i18n/9ns_%1.qm").arg(code));
}

Qt::LayoutDirection Localization::layoutDirection(const QString& code) {
    return code == QLatin1String("ar") || code == QLatin1String("fa")
        ? Qt::RightToLeft
        : Qt::LeftToRight;
}
