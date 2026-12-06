#include <QtTest/QtTest>

#include <winsock2.h>
#include <windows.h>
#include <winhttp.h>

#include "core/RuntimeError.h"

using runtime_errors::Category;
using runtime_errors::Domain;
using runtime_errors::classifyNativeError;
using runtime_errors::fromNativeError;

class TestRuntimeError : public QObject {
    Q_OBJECT

private slots:
    void win32CodesMapToCategories() {
        QVERIFY(classifyNativeError(Domain::Win32, ERROR_ACCESS_DENIED) == Category::PermissionDenied);
        QVERIFY(classifyNativeError(Domain::Win32, ERROR_FILE_NOT_FOUND) == Category::NotFound);
        QVERIFY(classifyNativeError(Domain::Win32, ERROR_TIMEOUT) == Category::TimedOut);
        QVERIFY(classifyNativeError(Domain::Win32, ERROR_NETWORK_UNREACHABLE) == Category::NetworkUnreachable);
    }

    void winsockCodesMapToCategories() {
        QVERIFY(classifyNativeError(Domain::Winsock, WSAEACCES) == Category::PermissionDenied);
        QVERIFY(classifyNativeError(Domain::Winsock, WSAETIMEDOUT) == Category::TimedOut);
        QVERIFY(classifyNativeError(Domain::Winsock, WSAECONNREFUSED) == Category::ConnectionRefused);
        QVERIFY(classifyNativeError(Domain::Winsock, WSAEHOSTUNREACH) == Category::NetworkUnreachable);
        QVERIFY(classifyNativeError(Domain::Winsock, WSAHOST_NOT_FOUND) == Category::NameResolutionFailed);
    }

    void winHttpCodesMapToCategories() {
        QVERIFY(classifyNativeError(Domain::WinHttp, ERROR_WINHTTP_TIMEOUT) == Category::TimedOut);
        const auto connectionFailureCategory =
            classifyNativeError(Domain::WinHttp, ERROR_WINHTTP_CANNOT_CONNECT);
        QVERIFY(connectionFailureCategory == Category::ConnectionFailed);
        const auto nameResolutionCategory =
            classifyNativeError(Domain::WinHttp, ERROR_WINHTTP_NAME_NOT_RESOLVED);
        QVERIFY(nameResolutionCategory == Category::NameResolutionFailed);
    }

    void classificationIsDomainSpecific() {
        const auto winsockTimeout = static_cast<std::uint32_t>(WSAETIMEDOUT);
        QVERIFY(classifyNativeError(Domain::Winsock, winsockTimeout) == Category::TimedOut);
        QVERIFY(classifyNativeError(Domain::Win32, winsockTimeout) == Category::Unknown);
    }

    void mappedNativeCodeAndDiagnosticAreRetained() {
        const auto nativeCode = static_cast<std::uint32_t>(WSAECONNREFUSED);
        const std::string diagnostic = "connect failed (Winsock 10061)";
        const auto error = fromNativeError(Domain::Winsock, nativeCode, diagnostic);

        QVERIFY(error.domain == Domain::Winsock);
        QVERIFY(error.category == Category::ConnectionRefused);
        QCOMPARE(error.nativeCode, nativeCode);
        QCOMPARE(error.diagnostic, diagnostic);
    }

    void unknownNativeCodeAndDiagnosticAreRetained() {
        constexpr std::uint32_t nativeCode = 0xDEADBEEF;
        const std::string diagnostic = "unrecognized platform diagnostic";
        const auto error = fromNativeError(Domain::WinHttp, nativeCode, diagnostic);

        QVERIFY(error.domain == Domain::WinHttp);
        QVERIFY(error.category == Category::Unknown);
        QCOMPARE(error.nativeCode, nativeCode);
        QCOMPARE(error.diagnostic, diagnostic);
    }
};

QTEST_APPLESS_MAIN(TestRuntimeError)
#include "test_runtimeerror.moc"
