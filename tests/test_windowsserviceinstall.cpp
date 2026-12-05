#include <QtTest/QtTest>

#include <algorithm>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

#include "core/WindowsService.h"
#include "core/WindowsServiceInstall.h"

namespace {

constexpr uintptr_t kManagerHandleValue = 1;
constexpr uintptr_t kServiceHandleValue = 2;

SC_HANDLE managerHandle() {
    return reinterpret_cast<SC_HANDLE>(kManagerHandleValue);
}

SC_HANDLE serviceHandle() {
    return reinterpret_cast<SC_HANDLE>(kServiceHandleValue);
}

struct FakeScm {
    DWORD error = ERROR_SUCCESS;
    DWORD createError = ERROR_SUCCESS;
    DWORD queryError = ERROR_SUCCESS;
    DWORD changeError = ERROR_ACCESS_DENIED;
    DWORD deleteError = ERROR_ACCESS_DENIED;
    bool managerOpen = true;
    bool modulePathOpen = true;
    bool serviceOpen = true;
    bool createExisting = false;
    bool createOtherFailure = false;
    bool queryFails = false;
    bool queryBufferRace = false;
    bool throwOnQuery = false;
    bool changeSucceeds = true;
    bool deleteSucceeds = true;
    bool throwStandardOnChange = false;
    bool throwUnknownOnChange = false;
    bool throwOnClose = false;
    int deleteCalls = 0;
    int queryCalls = 0;
    std::wstring queriedBinaryPath;
    std::wstring createdBinaryPath;
    std::vector<std::string> calls;

    static FakeScm* current;

    static FakeScm& self() { return *current; }

    static SC_HANDLE WINAPI openScManager(LPCWSTR, LPCWSTR, DWORD) {
        auto& fake = self();
        fake.calls.emplace_back("open-manager");
        if (!fake.managerOpen) {
            fake.error = ERROR_ACCESS_DENIED;
            return nullptr;
        }
        return managerHandle();
    }

    static SC_HANDLE WINAPI createService(SC_HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD, DWORD,
                                          LPCWSTR binaryPath, LPCWSTR, LPDWORD, LPCWSTR, LPCWSTR, LPCWSTR) {
        auto& fake = self();
        fake.calls.emplace_back("create-service");
        if (fake.createExisting) {
            fake.error = ERROR_SERVICE_EXISTS;
            return nullptr;
        }
        if (fake.createOtherFailure) {
            fake.error = fake.createError;
            return nullptr;
        }
        fake.createdBinaryPath = binaryPath ? binaryPath : L"";
        return serviceHandle();
    }

    static SC_HANDLE WINAPI openService(SC_HANDLE, LPCWSTR, DWORD) {
        auto& fake = self();
        fake.calls.emplace_back("open-service");
        if (!fake.serviceOpen) {
            fake.error = ERROR_ACCESS_DENIED;
            return nullptr;
        }
        return serviceHandle();
    }

    static BOOL WINAPI queryServiceConfig(SC_HANDLE, LPQUERY_SERVICE_CONFIGW config,
                                          DWORD bufferSize, LPDWORD bytesNeeded) {
        auto& fake = self();
        fake.calls.emplace_back("query-config");
        ++fake.queryCalls;
        if (fake.throwOnQuery) throw std::runtime_error("injected query exception");
        if (!config) {
            *bytesNeeded = static_cast<DWORD>(sizeof(QUERY_SERVICE_CONFIGW) +
                                              (fake.queriedBinaryPath.size() + 1) * sizeof(wchar_t));
            fake.error = ERROR_INSUFFICIENT_BUFFER;
            return FALSE;
        }
        if (fake.queryFails) {
            fake.error = fake.queryError;
            return FALSE;
        }
        if (fake.queryBufferRace) {
            *bytesNeeded = bufferSize + 64;
            fake.error = ERROR_INSUFFICIENT_BUFFER;
            return FALSE;
        }
        const size_t required = sizeof(QUERY_SERVICE_CONFIGW) +
                                (fake.queriedBinaryPath.size() + 1) * sizeof(wchar_t);
        if (bufferSize < required) {
            fake.error = ERROR_INSUFFICIENT_BUFFER;
            return FALSE;
        }
        auto* path = reinterpret_cast<wchar_t*>(reinterpret_cast<BYTE*>(config) + sizeof(*config));
        std::copy(fake.queriedBinaryPath.begin(), fake.queriedBinaryPath.end(), path);
        path[fake.queriedBinaryPath.size()] = L'\0';
        *config = {};
        config->lpBinaryPathName = path;
        *bytesNeeded = static_cast<DWORD>(required);
        return TRUE;
    }

    static BOOL WINAPI changeServiceConfig2(SC_HANDLE, DWORD, LPVOID) {
        auto& fake = self();
        fake.calls.emplace_back("change-description");
        if (fake.throwStandardOnChange) throw std::runtime_error("injected configuration exception");
        if (fake.throwUnknownOnChange) throw 17;
        if (!fake.changeSucceeds) {
            fake.error = fake.changeError;
            return FALSE;
        }
        return TRUE;
    }

    static BOOL WINAPI deleteService(SC_HANDLE) {
        auto& fake = self();
        fake.calls.emplace_back("delete-service");
        ++fake.deleteCalls;
        if (fake.deleteSucceeds) return TRUE;
        fake.error = fake.deleteError;
        return FALSE;
    }

    static BOOL WINAPI closeServiceHandle(SC_HANDLE handle) {
        auto& fake = self();
        fake.calls.emplace_back(handle == managerHandle() ? "close-manager" : "close-service");
        if (fake.throwOnClose) throw std::runtime_error("injected close exception");
        return TRUE;
    }

    static DWORD WINAPI getModuleFileName(HMODULE, LPWSTR buffer, DWORD bufferSize) {
        auto& fake = self();
        fake.calls.emplace_back("module-path");
        if (!fake.modulePathOpen) {
            fake.error = ERROR_ACCESS_DENIED;
            return 0;
        }
        const std::wstring path = L"C:\\test\\9ns.exe";
        if (bufferSize <= path.size()) {
            fake.error = ERROR_INSUFFICIENT_BUFFER;
            return bufferSize;
        }
        std::copy(path.begin(), path.end(), buffer);
        buffer[path.size()] = L'\0';
        return static_cast<DWORD>(path.size());
    }

    static DWORD WINAPI getLastError() { return self().error; }
};

FakeScm* FakeScm::current = nullptr;

service::detail::InstallApi fakeApi() {
    return {&FakeScm::openScManager, &FakeScm::createService, &FakeScm::openService,
            &FakeScm::queryServiceConfig, &FakeScm::changeServiceConfig2, &FakeScm::deleteService,
            &FakeScm::closeServiceHandle, &FakeScm::getModuleFileName, &FakeScm::getLastError};
}

bool callInstall(FakeScm& fake, std::string& error, service::detail::InstallOutcome& outcome) {
    FakeScm::current = &fake;
    return service::detail::installServiceWithApi(fakeApi(), error, &outcome);
}

size_t callIndex(const std::vector<std::string>& calls, const std::string& operation) {
    const auto found = std::find(calls.begin(), calls.end(), operation);
    return found == calls.end() ? calls.size() : static_cast<size_t>(found - calls.begin());
}

size_t callCount(const std::vector<std::string>& calls, const std::string& operation) {
    return static_cast<size_t>(std::count(calls.begin(), calls.end(), operation));
}

}  // namespace

class TestWindowsServiceInstall final : public QObject {
    Q_OBJECT

private slots:
    void createdServiceCommitsWithoutRollback();
    void descriptionFailureReportsSuccessfulRollbackOnce();
    void descriptionFailureReportsRollbackFailure();
    void deleteFailureWithZeroLastErrorUsesGenericFailureCode();
    void alreadyMarkedForDeletionIsReportedSeparately();
    void standardExceptionAfterCreationIsContainedAndRolledBack();
    void unknownExceptionAfterCreationIsContainedAndRolledBack();
    void existingMatchingServiceIsUpdatedButNeverDeleted();
    void existingServiceDescriptionFailureNeverDeletesRegistration();
    void existingConflictingServiceIsNeverDeleted();
    void managerFailureDoesNotCreateOrDeleteService();
    void modulePathFailureDoesNotCreateOrDeleteService();
    void createFailureDoesNotAttemptRollback();
    void existingServiceOpenFailureDoesNotDeleteRegistration();
    void existingServiceQueryFailureAndExceptionDoNotDeleteRegistration();
    void existingServiceQueryBufferRaceDoesNotDeleteRegistration();
    void destructorCleanupDoesNotPropagateCloseException();
};

void TestWindowsServiceInstall::createdServiceCommitsWithoutRollback() {
    FakeScm fake;
    std::string error;
    service::detail::InstallOutcome outcome;
    QVERIFY(callInstall(fake, error, outcome));
    QVERIFY(error.empty());
    QVERIFY(outcome.succeeded);
    QCOMPARE(fake.deleteCalls, 0);
    QVERIFY(fake.createdBinaryPath == std::wstring(L"\"C:\\test\\9ns.exe\" --service"));
    QVERIFY(callIndex(fake.calls, "close-service") < callIndex(fake.calls, "close-manager"));
    QCOMPARE(callCount(fake.calls, "close-service"), size_t(1));
    QCOMPARE(callCount(fake.calls, "close-manager"), size_t(1));
}

void TestWindowsServiceInstall::descriptionFailureReportsSuccessfulRollbackOnce() {
    FakeScm fake;
    fake.changeSucceeds = false;
    fake.changeError = ERROR_ACCESS_DENIED;
    fake.deleteSucceeds = true;
    std::string error;
    service::detail::InstallOutcome outcome;
    QVERIFY(!callInstall(fake, error, outcome));
    QCOMPARE(fake.deleteCalls, 1);
    QVERIFY(error.find("Windows error 5") != std::string::npos);
    QVERIFY(error.find("marked for deletion") != std::string::npos);
    QVERIFY(outcome.rollback == service::detail::RollbackDisposition::DeleteRequested);
    QVERIFY(callIndex(fake.calls, "delete-service") < callIndex(fake.calls, "close-service"));
    QVERIFY(callIndex(fake.calls, "close-service") < callIndex(fake.calls, "close-manager"));
    QCOMPARE(callCount(fake.calls, "close-service"), size_t(1));
    QCOMPARE(callCount(fake.calls, "close-manager"), size_t(1));
}

void TestWindowsServiceInstall::descriptionFailureReportsRollbackFailure() {
    FakeScm fake;
    fake.changeSucceeds = false;
    fake.deleteSucceeds = false;
    fake.deleteError = ERROR_ACCESS_DENIED;
    std::string error;
    service::detail::InstallOutcome outcome;
    QVERIFY(!callInstall(fake, error, outcome));
    QCOMPARE(fake.deleteCalls, 1);
    QVERIFY(error.find("rollback deletion failed or its final state is unknown") != std::string::npos);
    QVERIFY(error.find("service may remain registered") != std::string::npos);
    QVERIFY(outcome.rollback == service::detail::RollbackDisposition::FailedOrUnknown);
    QCOMPARE(outcome.rollbackError, DWORD(ERROR_ACCESS_DENIED));
}

void TestWindowsServiceInstall::deleteFailureWithZeroLastErrorUsesGenericFailureCode() {
    FakeScm fake;
    fake.changeSucceeds = false;
    fake.deleteSucceeds = false;
    fake.deleteError = ERROR_SUCCESS;
    std::string error;
    service::detail::InstallOutcome outcome;
    QVERIFY(!callInstall(fake, error, outcome));
    QCOMPARE(fake.deleteCalls, 1);
    QVERIFY(outcome.rollback == service::detail::RollbackDisposition::FailedOrUnknown);
    QCOMPARE(outcome.rollbackError, DWORD(ERROR_GEN_FAILURE));
    QVERIFY(error.find("rollback deletion failed or its final state is unknown (Windows error 31)") !=
            std::string::npos);
}

void TestWindowsServiceInstall::alreadyMarkedForDeletionIsReportedSeparately() {
    FakeScm fake;
    fake.changeSucceeds = false;
    fake.deleteSucceeds = false;
    fake.deleteError = ERROR_SERVICE_MARKED_FOR_DELETE;
    std::string error;
    service::detail::InstallOutcome outcome;
    QVERIFY(!callInstall(fake, error, outcome));
    QCOMPARE(fake.deleteCalls, 1);
    QVERIFY(outcome.rollback == service::detail::RollbackDisposition::AlreadyMarkedForDeletion);
    QVERIFY(error.find("already marked for deletion") != std::string::npos);
    QVERIFY(error.find("rollback deletion failed") == std::string::npos);
}

void TestWindowsServiceInstall::standardExceptionAfterCreationIsContainedAndRolledBack() {
    FakeScm fake;
    fake.throwStandardOnChange = true;
    std::string error;
    service::detail::InstallOutcome outcome;
    QVERIFY(!callInstall(fake, error, outcome));
    QVERIFY(outcome.caughtException);
    QVERIFY(outcome.rollback == service::detail::RollbackDisposition::DeleteRequested);
    QCOMPARE(fake.deleteCalls, 1);
    QVERIFY(error.find("injected configuration exception") != std::string::npos);
    QVERIFY(callIndex(fake.calls, "delete-service") < callIndex(fake.calls, "close-service"));
}

void TestWindowsServiceInstall::unknownExceptionAfterCreationIsContainedAndRolledBack() {
    FakeScm fake;
    fake.throwUnknownOnChange = true;
    std::string error;
    service::detail::InstallOutcome outcome;
    QVERIFY(!callInstall(fake, error, outcome));
    QVERIFY(outcome.caughtException);
    QVERIFY(outcome.rollback == service::detail::RollbackDisposition::DeleteRequested);
    QCOMPARE(fake.deleteCalls, 1);
    QVERIFY(error.find("unknown exception") != std::string::npos);
}

void TestWindowsServiceInstall::existingMatchingServiceIsUpdatedButNeverDeleted() {
    FakeScm fake;
    fake.createExisting = true;
    fake.queriedBinaryPath = L"\"C:\\test\\9ns.exe\" --service";
    std::string error;
    service::detail::InstallOutcome outcome;
    QVERIFY(callInstall(fake, error, outcome));
    QVERIFY(error.empty());
    QCOMPARE(fake.deleteCalls, 0);
    QVERIFY(callIndex(fake.calls, "query-config") < fake.calls.size());
}

void TestWindowsServiceInstall::existingServiceDescriptionFailureNeverDeletesRegistration() {
    FakeScm fake;
    fake.createExisting = true;
    fake.queriedBinaryPath = L"\"C:\\test\\9ns.exe\" --service";
    fake.changeSucceeds = false;
    fake.changeError = ERROR_ACCESS_DENIED;
    std::string error;
    service::detail::InstallOutcome outcome;
    QVERIFY(!callInstall(fake, error, outcome));
    QCOMPARE(fake.deleteCalls, 0);
    QVERIFY(outcome.rollback == service::detail::RollbackDisposition::NotNeeded);
    QVERIFY(error.find("cannot set service description") != std::string::npos);
}

void TestWindowsServiceInstall::existingConflictingServiceIsNeverDeleted() {
    FakeScm fake;
    fake.createExisting = true;
    fake.queriedBinaryPath = L"C:\\other\\application.exe";
    std::string error;
    service::detail::InstallOutcome outcome;
    QVERIFY(!callInstall(fake, error, outcome));
    QCOMPARE(fake.deleteCalls, 0);
    QVERIFY(error.find("points to another executable") != std::string::npos);
}

void TestWindowsServiceInstall::managerFailureDoesNotCreateOrDeleteService() {
    FakeScm fake;
    fake.managerOpen = false;
    std::string error;
    service::detail::InstallOutcome outcome;
    QVERIFY(!callInstall(fake, error, outcome));
    QVERIFY(error.find("cannot open Service Control Manager") != std::string::npos);
    QCOMPARE(fake.deleteCalls, 0);
    QCOMPARE(callIndex(fake.calls, "create-service"), fake.calls.size());
}

void TestWindowsServiceInstall::modulePathFailureDoesNotCreateOrDeleteService() {
    FakeScm fake;
    fake.modulePathOpen = false;
    std::string error;
    service::detail::InstallOutcome outcome;
    QVERIFY(!callInstall(fake, error, outcome));
    QCOMPARE(fake.deleteCalls, 0);
    QVERIFY(error.find("cannot read executable path") != std::string::npos);
    QVERIFY(callIndex(fake.calls, "close-manager") < fake.calls.size());
    QCOMPARE(callIndex(fake.calls, "create-service"), fake.calls.size());
}

void TestWindowsServiceInstall::createFailureDoesNotAttemptRollback() {
    FakeScm fake;
    fake.createOtherFailure = true;
    fake.createError = ERROR_ACCESS_DENIED;
    std::string error;
    service::detail::InstallOutcome outcome;
    QVERIFY(!callInstall(fake, error, outcome));
    QCOMPARE(fake.deleteCalls, 0);
    QVERIFY(error.find("cannot create service") != std::string::npos);
    QVERIFY(error.find("Windows error 5") != std::string::npos);
    QVERIFY(callIndex(fake.calls, "close-manager") < fake.calls.size());
}

void TestWindowsServiceInstall::existingServiceOpenFailureDoesNotDeleteRegistration() {
    FakeScm fake;
    fake.createExisting = true;
    fake.serviceOpen = false;
    std::string error;
    service::detail::InstallOutcome outcome;
    QVERIFY(!callInstall(fake, error, outcome));
    QCOMPARE(fake.deleteCalls, 0);
    QVERIFY(error.find("cannot inspect existing service") != std::string::npos);
}

void TestWindowsServiceInstall::existingServiceQueryFailureAndExceptionDoNotDeleteRegistration() {
    FakeScm queryFailure;
    queryFailure.createExisting = true;
    queryFailure.queriedBinaryPath = L"\"C:\\test\\9ns.exe\" --service";
    queryFailure.queryFails = true;
    std::string error;
    service::detail::InstallOutcome outcome;
    QVERIFY(!callInstall(queryFailure, error, outcome));
    QCOMPARE(queryFailure.deleteCalls, 0);
    QVERIFY(error.find("cannot read existing service configuration") != std::string::npos);

    FakeScm queryException;
    queryException.createExisting = true;
    queryException.queriedBinaryPath = L"\"C:\\test\\9ns.exe\" --service";
    queryException.throwOnQuery = true;
    error.clear();
    QVERIFY(!callInstall(queryException, error, outcome));
    QCOMPARE(queryException.deleteCalls, 0);
    QVERIFY(outcome.caughtException);
    QVERIFY(error.find("injected query exception") != std::string::npos);
}

void TestWindowsServiceInstall::existingServiceQueryBufferRaceDoesNotDeleteRegistration() {
    FakeScm fake;
    fake.createExisting = true;
    fake.queriedBinaryPath = L"\"C:\\test\\9ns.exe\" --service";
    fake.queryBufferRace = true;
    std::string error;
    service::detail::InstallOutcome outcome;
    QVERIFY(!callInstall(fake, error, outcome));
    QCOMPARE(fake.queryCalls, 2);
    QCOMPARE(fake.deleteCalls, 0);
    QVERIFY(error.find("cannot read existing service configuration") != std::string::npos);
    QVERIFY(error.find("Windows error 122") != std::string::npos);
}

void TestWindowsServiceInstall::destructorCleanupDoesNotPropagateCloseException() {
    FakeScm fake;
    fake.throwOnClose = true;
    std::string error;
    service::detail::InstallOutcome outcome;
    QVERIFY(callInstall(fake, error, outcome));
    QVERIFY(error.empty());
    QCOMPARE(fake.deleteCalls, 0);
    QVERIFY(callIndex(fake.calls, "close-service") < fake.calls.size());
}

QTEST_GUILESS_MAIN(TestWindowsServiceInstall)
#include "test_windowsserviceinstall.moc"
