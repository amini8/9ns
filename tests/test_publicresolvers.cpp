#include <QtTest/QtTest>

#include <QFile>
#include <QTemporaryDir>

#include "PublicResolverFixtures.h"
#include "ui/PublicResolverImport.h"

using namespace publicResolverFixtures;

namespace {

std::filesystem::path cachePath(const QTemporaryDir& dir) {
    return std::filesystem::path(dir.path().toStdWString()) / "resolvers.md";
}

QByteArray bytesAt(const std::filesystem::path& path) {
    QFile file(QString::fromStdWString(path.wstring()));
    if (!file.open(QIODevice::ReadOnly)) return {};
    return file.readAll();
}

resolvers::ListIo fetched(const std::string& text) {
    resolvers::ListIo io;
    io.fetch = [text](const std::string&, std::string& out, std::string&) { out = text; return true; };
    return io;
}

}  // namespace

class TestPublicResolvers : public QObject {
    Q_OBJECT

private slots:
    void parsedProtocols_data() {
        QTest::addColumn<int>("protocol");
        QTest::addColumn<QString>("label");
        QTest::addColumn<QString>("type");
        QTest::newRow("dnscrypt") << 0x01 << QStringLiteral("DNSCrypt") << QStringLiteral("dnscrypt");
        QTest::newRow("doh") << 0x02 << QStringLiteral("DoH") << QStringLiteral("doh");
        QTest::newRow("doq") << 0x04 << QStringLiteral("DoQ") << QStringLiteral("doq");
        QTest::newRow("odoh") << 0x05 << QStringLiteral("ODoH") << QStringLiteral("odoh");
        QTest::newRow("relay") << 0x81 << QStringLiteral("Relay") << QStringLiteral("");
        QTest::newRow("odoh-relay") << 0x85 << QStringLiteral("ODoH Relay") << QStringLiteral("");
    }

    void parsedProtocols() {
        QFETCH(int, protocol);
        QFETCH(QString, label);
        QFETCH(QString, type);
        const auto entry = item(static_cast<unsigned char>(protocol));
        const auto parsed = resolvers::parseMarkdown(markdown(entry));
        QCOMPARE(parsed.size(), size_t(1));
        QCOMPARE(QString::fromStdString(parsed[0].protocol), label);
        QVERIFY(parsed[0].dnssec && parsed[0].noLog && parsed[0].noFilter);
        UpstreamConfig upstream;
        std::string error;
        QCOMPARE(resolvers::resolverCandidate(entry, upstream, error), !type.isEmpty());
        if (!type.isEmpty()) QCOMPARE(QString::fromStdString(upstream.type), type);
        else QVERIFY(error.find("relay") != std::string::npos);
    }

    void malformedDoesNotBecomeDnscrypt() {
        auto entry = item(0x02);
        entry.stamp = "sdns://!";
        const auto parsed = resolvers::parseMarkdown(markdown(entry));
        QCOMPARE(parsed.size(), size_t(1));
        QCOMPARE(parsed[0].protocol, std::string("Invalid"));
        UpstreamConfig upstream;
        std::string error;
        QVERIFY(!resolvers::resolverCandidate(entry, upstream, error));
    }

    void userFilesParseMarkdownCsvAndText() {
        std::string error;
        const auto resolver = item(0x02, "CSV, Resolver");
        const auto relay = item(0x85, "CSV Relay");

        const auto markdownItems = resolvers::parseUserFile(markdown(resolver) + markdown(relay), "md", error);
        QVERIFY(error.empty());
        QCOMPARE(markdownItems.size(), size_t(2));
        QCOMPARE(markdownItems[0].protocol, std::string("DoH"));
        QCOMPARE(markdownItems[1].protocol, std::string("ODoH Relay"));
        const auto markdownExtensionItems = resolvers::parseUserFile(markdown(resolver), ".markdown", error);
        QVERIFY(error.empty());
        QCOMPARE(markdownExtensionItems.size(), size_t(1));
        QCOMPARE(markdownExtensionItems[0].name, resolver.name);

        const std::string csv =
            "name,stamp,description,dnssec,no_log,no_filter\r\n"
            "\"CSV, Resolver\",\"" + resolver.stamp + "\",\"DNSSEC, no logs, non-filtering\",true,yes,1\r\n" +
            "CSV Relay," + relay.stamp + ",relay description,false,false,false\r\n";
        const auto csvItems = resolvers::parseUserFile(csv, ".CSV", error);
        QVERIFY(error.empty());
        QCOMPARE(csvItems.size(), size_t(2));
        QCOMPARE(csvItems[0].name, std::string("CSV, Resolver"));
        QCOMPARE(csvItems[0].protocol, std::string("DoH"));
        QVERIFY(csvItems[0].dnssec && csvItems[0].noLog && csvItems[0].noFilter);
        QCOMPARE(csvItems[1].protocol, std::string("ODoH Relay"));
        const auto headerlessCsvItems = resolvers::parseUserFile("\"CSV Relay\"," + relay.stamp + "\n", "csv", error);
        QVERIFY(error.empty());
        QCOMPARE(headerlessCsvItems.size(), size_t(1));
        QCOMPARE(headerlessCsvItems[0].name, std::string("CSV Relay"));
        QCOMPARE(headerlessCsvItems[0].protocol, std::string("ODoH Relay"));

        const auto textItems = resolvers::parseUserFile(resolver.stamp + "\n" + relay.stamp + "\n", "txt", error);
        QVERIFY(error.empty());
        QCOMPARE(textItems.size(), size_t(2));
        QCOMPARE(textItems[0].name, std::string("Imported 1"));
        QCOMPARE(textItems[0].protocol, std::string("DoH"));
        QCOMPARE(textItems[1].protocol, std::string("ODoH Relay"));
        const auto namedTextItems = resolvers::parseUserFile(
            "Example Resolver: " + resolver.stamp + "\n- Example Relay " + relay.stamp + "\n", "txt", error);
        QVERIFY(error.empty());
        QCOMPARE(namedTextItems.size(), size_t(2));
        QCOMPARE(namedTextItems[0].name, std::string("Example Resolver"));
        QCOMPARE(namedTextItems[1].name, std::string("Example Relay"));

        const auto markdownTextItems = resolvers::parseUserFile(markdown(resolver), "txt", error);
        QVERIFY(error.empty());
        QCOMPARE(markdownTextItems.size(), size_t(1));
        QCOMPARE(markdownTextItems[0].name, resolver.name);

        QVERIFY(resolvers::parseUserFile("name,stamp\n\"missing close", "csv", error).empty());
        QVERIFY(error.find("unterminated") != std::string::npos);
        QVERIFY(resolvers::parseUserFile("not a resolver list", "txt", error).empty());
        QVERIFY(error.find("no resolver") != std::string::npos);
    }

    void userCsvHandlesBomEscapedQuotesAndMultilineFields() {
        const auto resolver = item(0x02, "Resolver");
        std::string csv =
            "\xEF\xBB\xBFResolver-Stamp,Server,No-Filter,Description\r\n";
        csv += "\"" + resolver.stamp +
               "\",\"A \"\"Quoted\"\" Resolver\",yes,\"first line\r\nsecond line\"\r\n";

        std::string error;
        resolvers::ListErrorCode errorCode = resolvers::ListErrorCode::None;
        const auto entries = resolvers::parseUserFile(csv, ".CSV", error, &errorCode);

        QVERIFY(error.empty());
        QVERIFY(errorCode == resolvers::ListErrorCode::None);
        QCOMPARE(entries.size(), size_t(1));
        QCOMPARE(entries[0].name, std::string("A \"Quoted\" Resolver"));
        QCOMPARE(entries[0].stamp, resolver.stamp);
        QCOMPARE(entries[0].description, std::string("first line\r\nsecond line"));
        QVERIFY(entries[0].noFilter);
        QCOMPARE(entries[0].protocol, std::string("DoH"));
    }

    void userTextSkipsCommentsAndCleansBulletNames() {
        const auto resolver = item(0x02, "Resolver");
        const auto relay = item(0x85, "Relay");
        std::string text = "# resolver list\r\n\r\n// comment\r\n";
        text += "- Resolver One: " + resolver.stamp + " trailing detail\r\n";
        text += "* Relay Two | " + relay.stamp + "\r\n";
        text += resolver.stamp + "\r\n";

        std::string error;
        resolvers::ListErrorCode errorCode = resolvers::ListErrorCode::None;
        const auto entries = resolvers::parseUserFile(text, ".TXT", error, &errorCode);

        QVERIFY(error.empty());
        QVERIFY(errorCode == resolvers::ListErrorCode::None);
        QCOMPARE(entries.size(), size_t(3));
        QCOMPARE(entries[0].name, std::string("Resolver One"));
        QCOMPARE(entries[1].name, std::string("Relay Two"));
        QCOMPARE(entries[2].name, std::string("Imported 3"));
        QCOMPARE(entries[0].stamp, resolver.stamp);
        QCOMPARE(entries[1].stamp, relay.stamp);
        QCOMPARE(entries[2].stamp, resolver.stamp);
    }

    void mixedSelectionIsAtomic() {
        const Config original = config();
        for (unsigned char protocol : {0x81, 0x85, 0xff}) {
            auto invalid = item(protocol);
            if (protocol == 0xff) invalid.stamp = "broken";
            for (const auto& pool : {std::optional<std::string>{}, std::optional<std::string>{"pool"}}) {
                Config candidate = original;
                std::string error;
                QVERIFY(!resolvers::importCandidate(original, {item(0x02), invalid}, pool, candidate, error));
                QCOMPARE(candidate.upstreams.size(), original.upstreams.size());
                QVERIFY(candidate.pools.empty());
                QVERIFY(!error.empty());
            }
        }
    }

    void namesMembersAndValidation() {
        Config original = config();
        Config candidate;
        std::string error;
        const auto first = item(0x02, "existing");
        const auto second = item(0x04, "existing");
        QVERIFY(resolvers::importCandidate(original, {first, second}, std::string(" pool "), candidate, error));
        QCOMPARE(candidate.upstreams[1].name, std::string("existing-2"));
        QCOMPARE(candidate.upstreams[2].name, std::string("existing-3"));
        QCOMPARE(candidate.pools[0].name, std::string("pool"));
        QCOMPARE(candidate.pools[0].servers.size(), size_t(2));
        QCOMPARE(candidate.upstreams[2].type, std::string("doq"));
        Config reused;
        QVERIFY(resolvers::importCandidate(candidate, {first, first, second}, std::string("another"), reused, error));
        QCOMPARE(reused.upstreams.size(), candidate.upstreams.size());
        QCOMPARE(reused.pools.back().servers.size(), size_t(2));
        for (const std::string name : {"", " ", "existing", "pool"}) {
            Config untouched = original;
            QVERIFY(!resolvers::importCandidate(candidate, {first, second}, name, untouched, error));
            QCOMPARE(untouched.upstreams.size(), original.upstreams.size());
        }
        QVERIFY(!resolvers::importCandidate(original, {first, first}, std::string("pool"), candidate, error));
        original.defaultTarget = "missing";
        QVERIFY(!resolvers::importCandidate(original, {first}, std::nullopt, candidate, error));
        QVERIFY(error.find("default target") != std::string::npos);
    }

    void boundedReadCompletion() {
        std::string content = "unchanged";
        std::string error;
        resolvers::ListErrorCode errorCode = resolvers::ListErrorCode::None;
        int calls = 0;
        QVERIFY(!resolvers::readBounded([&](std::string& chunk, bool&, std::string& err) {
            if (++calls == 1) { chunk = markdown(item(0x02)); return true; }
            err = "injected read failure";
            return false;
        }, content, error, &errorCode));
        QVERIFY(errorCode == resolvers::ListErrorCode::ReadFailed);
        QCOMPARE(content, std::string("unchanged"));
        QCOMPARE(error, std::string("injected read failure"));
        const auto noProgressRead = [](std::string&, bool&, std::string&) {
            return true;
        };
        QVERIFY(!resolvers::readBounded(noProgressRead, content, error, &errorCode));
        QVERIFY(errorCode == resolvers::ListErrorCode::ReadMadeNoProgress);
        QVERIFY(error.find("no progress") != std::string::npos);
        const auto emptyRead = [](std::string&, bool& eof, std::string&) {
            eof = true;
            return true;
        };
        QVERIFY(!resolvers::readBounded(emptyRead, content, error, &errorCode));
        QVERIFY(errorCode == resolvers::ListErrorCode::EmptyInput);
        QVERIFY(!resolvers::readBounded([](std::string& chunk, bool& eof, std::string&) {
            chunk.assign(resolvers::kMaxListBytes + 1, 'x');
            eof = true;
            return true;
        }, content, error, &errorCode));
        QVERIFY(errorCode == resolvers::ListErrorCode::SizeLimitExceeded);
        calls = 0;
        QVERIFY(resolvers::readBounded([&](std::string& chunk, bool& eof, std::string&) {
            chunk = ++calls == 1 ? "abc" : "def"; eof = calls == 2; return true;
        }, content, error, &errorCode));
        QVERIFY(errorCode == resolvers::ListErrorCode::None);
        QCOMPARE(content, std::string("abcdef"));
        QVERIFY(error.empty());
    }

    void userFileErrorsHaveStableCodes() {
        std::string error;
        resolvers::ListErrorCode errorCode = resolvers::ListErrorCode::None;

        const std::string malformedCsvText = "name,stamp\n\"missing close";
        const auto malformedCsv = resolvers::parseUserFile(
            malformedCsvText, "csv", error, &errorCode);
        QVERIFY(malformedCsv.empty());
        QVERIFY(errorCode == resolvers::ListErrorCode::CsvUnterminatedQuotedField);
        const auto noEntries = resolvers::parseUserFile(
            "not a resolver list", "txt", error, &errorCode);
        QVERIFY(noEntries.empty());
        QVERIFY(errorCode == resolvers::ListErrorCode::NoEntries);
        const auto unsupportedType =
            resolvers::parseUserFile("anything", "json", error, &errorCode);
        QVERIFY(unsupportedType.empty());
        QVERIFY(errorCode == resolvers::ListErrorCode::UnsupportedFileType);
        const std::string oversized(resolvers::kMaxListBytes + 1, 'x');
        const auto oversizedInput =
            resolvers::parseUserFile(oversized, "txt", error, &errorCode);
        QVERIFY(oversizedInput.empty());
        QVERIFY(errorCode == resolvers::ListErrorCode::SizeLimitExceeded);
    }

    void cacheRefreshAndFailurePreservation() {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const auto path = cachePath(dir);
        const auto oldText = markdown(item(0x02, "old"));
        const auto freshText = markdown(item(0x04, "fresh"));
        std::string out;
        std::string error;
        QVERIFY(resolvers::loadList("fixture", path, true, out, error, fetched(oldText)));
        QCOMPARE(bytesAt(path).toStdString(), oldText);
        for (const auto& bad : {std::string{}, std::string("not a list"), std::string(resolvers::kMaxListBytes + 1, 'x'),
                                std::string("## invalid\nsdns://!\n")}) {
            out = "unchanged";
            QVERIFY(!resolvers::loadList("fixture", path, true, out, error, fetched(bad)));
            QCOMPARE(out, std::string("unchanged"));
            QCOMPARE(bytesAt(path).toStdString(), oldText);
            QVERIFY(!error.empty());
        }
        auto io = fetched(freshText);
        io.fetch = [](const std::string&, std::string& text, std::string& err) {
            text = markdown(item(0x02)); err = "partial fetch failed"; return false;
        };
        QVERIFY(!resolvers::loadList("fixture", path, true, out, error, io));
        QCOMPARE(bytesAt(path).toStdString(), oldText);
        io = fetched(freshText);
        io.write = [](const auto&, const auto&, std::string& err) { err = "replacement failed"; return false; };
        QVERIFY(!resolvers::loadList("fixture", path, true, out, error, io));
        QCOMPARE(bytesAt(path).toStdString(), oldText);
        QVERIFY(resolvers::loadList("fixture", path, true, out, error, fetched(freshText)));
        QCOMPARE(bytesAt(path).toStdString(), freshText);
        QVERIFY(error.empty());
        io.fetch = [](const auto&, auto&, auto&) { QTest::qFail("cache must avoid fetch", __FILE__, __LINE__); return false; };
        QVERIFY(resolvers::loadList("fixture", path, false, out, error, io));
        QCOMPARE(out, freshText);
    }

    void cacheReadErrorsAndInvalidData() {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const auto path = cachePath(dir);
        const auto valid = markdown(item(0x02));
        std::string out, error;
        QVERIFY(resolvers::loadList("fixture", path, true, out, error, fetched(valid)));
        auto io = fetched(valid);
        io.fetch = [](const auto&, auto&, std::string& err) { err = "fetch failed"; return false; };
        io.read = [](const auto&, std::string& text, std::string& err) { text = "partial"; err = "read failed"; return false; };
        out = "unchanged";
        QVERIFY(!resolvers::loadList("fixture", path, false, out, error, io));
        QCOMPARE(out, std::string("unchanged"));
        QCOMPARE(bytesAt(path).toStdString(), valid);
        io.read = [](const auto&, std::string& text, std::string&) { text = "not markdown"; return true; };
        QVERIFY(!resolvers::loadList("fixture", path, false, out, error, io));
        QCOMPARE(error, std::string("fetch failed"));
        QFile bad(QString::fromStdWString(path.wstring()));
        QVERIFY(bad.open(QIODevice::WriteOnly | QIODevice::Truncate));
        QCOMPARE(bad.write("bad"), qint64(3));
        bad.close();
        QVERIFY(resolvers::loadList("fixture", path, false, out, error, fetched(valid)));
        QCOMPARE(out, valid);
        QCOMPARE(bytesAt(path).toStdString(), valid);
        QVERIFY(error.empty());
        QVERIFY(bad.open(QIODevice::WriteOnly | QIODevice::Truncate));
        bad.close();
        out = "unchanged";
        QVERIFY(!resolvers::loadList("fixture", path, false, out, error, io));
        QCOMPARE(out, std::string("unchanged"));
        QVERIFY(bytesAt(path).isEmpty());
        QVERIFY(resolvers::loadList("fixture", path, false, out, error, fetched(valid)));
        QCOMPARE(bytesAt(path).toStdString(), valid);
        io = fetched(valid);
        io.read = [](const auto&, auto&, std::string& err) { err = "unreadable"; return false; };
        QVERIFY(resolvers::loadList("fixture", path, false, out, error, io));
        QVERIFY(error.empty());
    }

    void actualReplacementFailure() {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const auto path = cachePath(dir);
        QVERIFY(std::filesystem::create_directory(path));
        const auto sentinel = path / "keep";
        QFile file(QString::fromStdWString(sentinel.wstring()));
        QVERIFY(file.open(QIODevice::WriteOnly));
        QCOMPARE(file.write("old"), qint64(3));
        file.close();
        std::string out = "unchanged", error;
        QVERIFY(!resolvers::loadList("fixture", path, true, out, error, fetched(markdown(item(0x02)))));
        QCOMPARE(bytesAt(sentinel), QByteArray("old"));
        QCOMPARE(out, std::string("unchanged"));
    }

    void multiListPartialSuccess() {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        resolvers::ListIo io;
        io.fetch = [](const std::string& url, std::string& text, std::string& error) {
            if (url == resolvers::kPublicResolversUrl) { text = markdown(item(0x02)); return true; }
            error = "unavailable"; return false;
        };
        std::string error = "stale";
        auto entries = resolvers::loadAll(true, error, cachePath(dir).parent_path(), io);
        QCOMPARE(entries.size(), size_t(1));
        QVERIFY(error.empty());
        io.fetch = [](const auto&, auto&, std::string& err) { err = "all failed"; return false; };
        entries = resolvers::loadAll(true, error, cachePath(dir).parent_path(), io);
        QVERIFY(entries.empty());
        QVERIFY(error.find("all failed") != std::string::npos);
    }
};

QTEST_GUILESS_MAIN(TestPublicResolvers)
#include "test_publicresolvers.moc"
