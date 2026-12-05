#include "core/WindowsServiceInstall.h"

#include <algorithm>
#include <array>
#include <cwchar>
#include <exception>
#include <utility>
#include <vector>

#include "core/WindowsService.h"

namespace service::detail {
namespace {

bool isComplete(const InstallApi& api) noexcept {
    return api.openScManager && api.createService && api.openService && api.queryServiceConfig &&
           api.changeServiceConfig2 && api.deleteService && api.closeServiceHandle &&
           api.getModuleFileName && api.getLastError;
}

DWORD lastError(const InstallApi& api) noexcept {
    try {
        const DWORD code = api.getLastError ? api.getLastError() : ERROR_GEN_FAILURE;
        return code == ERROR_SUCCESS ? ERROR_GEN_FAILURE : code;
    } catch (...) {
        return ERROR_GEN_FAILURE;
    }
}

void setFailure(InstallOutcome& outcome, const char* operation, DWORD code) noexcept {
    outcome.succeeded = false;
    outcome.operation = operation;
    outcome.operationError = code;
}

bool getModulePath(const InstallApi& api, std::wstring& path, InstallOutcome& outcome) {
    path.assign(260, L'\0');
    for (;;) {
        const DWORD length = api.getModuleFileName(nullptr, path.data(), static_cast<DWORD>(path.size()));
        if (length == 0) {
            DWORD code = lastError(api);
            if (code == ERROR_SUCCESS) code = ERROR_GEN_FAILURE;
            setFailure(outcome, "cannot read executable path", code);
            path.clear();
            return false;
        }
        if (length < path.size()) {
            path.resize(length);
            return true;
        }
        if (path.size() >= 32768) {
            setFailure(outcome, "executable path exceeds the Windows path limit", ERROR_FILENAME_EXCED_RANGE);
            path.clear();
            return false;
        }
        path.resize((std::min)(path.size() * 2, size_t(32768)));
    }
}

class ScHandle final {
public:
    ScHandle(const InstallApi& api, SC_HANDLE value = nullptr) noexcept : api_(&api), value_(value) {}
    ~ScHandle() noexcept { reset(); }

    ScHandle(const ScHandle&) = delete;
    ScHandle& operator=(const ScHandle&) = delete;

    ScHandle(ScHandle&& other) noexcept : api_(other.api_), value_(other.value_) {
        other.value_ = nullptr;
    }

    ScHandle& operator=(ScHandle&& other) noexcept {
        if (this != &other) {
            reset();
            api_ = other.api_;
            value_ = other.value_;
            other.value_ = nullptr;
        }
        return *this;
    }

    SC_HANDLE get() const noexcept { return value_; }
    explicit operator bool() const noexcept { return value_ != nullptr; }

private:
    void reset() noexcept {
        if (!value_) return;
        try {
            (void)api_->closeServiceHandle(value_);
        } catch (...) {
            
        }
        value_ = nullptr;
    }

    const InstallApi* api_;
    SC_HANDLE value_;
};

class CreatedServiceRollback final {
public:
    CreatedServiceRollback(const InstallApi& api, SC_HANDLE service, bool created,
                           InstallOutcome& outcome) noexcept
        : api_(api), service_(service), outcome_(outcome), armed_(created && service != nullptr) {}

    ~CreatedServiceRollback() noexcept { rollbackNow(); }

    CreatedServiceRollback(const CreatedServiceRollback&) = delete;
    CreatedServiceRollback& operator=(const CreatedServiceRollback&) = delete;

    void rollbackNow() noexcept {
        if (!armed_) return;
        armed_ = false;
        try {
            if (api_.deleteService(service_)) {
                outcome_.rollback = RollbackDisposition::DeleteRequested;
                outcome_.rollbackError = ERROR_SUCCESS;
                return;
            }
            const DWORD code = lastError(api_);
            if (code == ERROR_SERVICE_MARKED_FOR_DELETE) {
                outcome_.rollback = RollbackDisposition::AlreadyMarkedForDeletion;
                outcome_.rollbackError = code;
                return;
            }
            outcome_.rollback = RollbackDisposition::FailedOrUnknown;
            outcome_.rollbackError = code;
        } catch (...) {
            outcome_.rollback = RollbackDisposition::FailedOrUnknown;
            outcome_.rollbackError = ERROR_GEN_FAILURE;
        }
    }

    void commit() noexcept { armed_ = false; }

private:
    const InstallApi& api_;
    SC_HANDLE service_; 
    InstallOutcome& outcome_;
    bool armed_;
};

bool runInstallTransaction(const InstallApi& api,
                           InstallOutcome& outcome) {
    ScHandle manager(api, api.openScManager(nullptr, nullptr,
                                            SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE));
    if (!manager) {
        setFailure(outcome, "cannot open Service Control Manager", lastError(api));
        return false;
    }

    std::wstring modulePath;
    if (!getModulePath(api, modulePath, outcome)) return false;

    const std::wstring binPath = L"\"" + modulePath + L"\" --service";
    ScHandle serviceHandle(api, api.createService(
        manager.get(), kServiceName, kServiceDisplayName, SERVICE_CHANGE_CONFIG | DELETE,
        SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, binPath.c_str(),
        nullptr, nullptr, nullptr, nullptr, nullptr));
    const bool created = static_cast<bool>(serviceHandle);
    CreatedServiceRollback rollback(api, serviceHandle.get(), created, outcome);

    if (!created) {
        const DWORD createError = lastError(api);
        if (createError != ERROR_SERVICE_EXISTS) {
            setFailure(outcome, "cannot create service", createError);
            return false;
        }

        serviceHandle = ScHandle(api, api.openService(
            manager.get(), kServiceName, SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG));
        if (!serviceHandle) {
            setFailure(outcome, "cannot inspect existing service", lastError(api));
            return false;
        }

        DWORD needed = 0;
        (void)api.queryServiceConfig(serviceHandle.get(), nullptr, 0, &needed);
        if (needed == 0) {
            DWORD code = lastError(api);
            if (code == ERROR_SUCCESS) code = ERROR_INVALID_DATA;
            setFailure(outcome, "cannot read existing service configuration", code);
            return false;
        }

        std::vector<BYTE> configBuffer(needed);
        auto* config = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(configBuffer.data());
        if (!api.queryServiceConfig(serviceHandle.get(), config, needed, &needed)) {
            setFailure(outcome, "cannot read existing service configuration", lastError(api));
            return false;
        }
        if (!config->lpBinaryPathName || _wcsicmp(config->lpBinaryPathName, binPath.c_str()) != 0) {
            setFailure(outcome,
                       "a service named 9NSService already exists but points to another executable; "
                       "use the installer to upgrade or remove the conflicting service first",
                       ERROR_SERVICE_EXISTS);
            return false;
        }
    }

    SERVICE_DESCRIPTIONW description{};
    description.lpDescription = const_cast<LPWSTR>(kServiceDescription);
    if (!api.changeServiceConfig2(serviceHandle.get(), SERVICE_CONFIG_DESCRIPTION, &description)) {
        setFailure(outcome, "cannot set service description for 9NSService", lastError(api));
        rollback.rollbackNow();
        return false;
    }

    rollback.commit();
    outcome.succeeded = true;
    outcome.operation = nullptr;
    outcome.operationError = ERROR_SUCCESS;
    outcome.rollback = RollbackDisposition::NotNeeded;
    outcome.rollbackError = ERROR_SUCCESS;
    return true;
}

void formatError(const InstallOutcome& outcome, const char* exceptionMessage,
                 std::string& error) noexcept {
    error.clear();
    try {
        if (outcome.operation) {
            error = outcome.operation;
            if (outcome.operationError != ERROR_SUCCESS) {
                error += " (Windows error ";
                error += std::to_string(outcome.operationError);
                error += ")";
            }
        } else {
            error = "service installation failed";
        }
        if (exceptionMessage && *exceptionMessage) {
            error += "; exception: ";
            error += exceptionMessage;
        }
        switch (outcome.rollback) {
            case RollbackDisposition::NotNeeded:
                break;
            case RollbackDisposition::DeleteRequested:
                error += "; newly created service marked for deletion";
                break;
            case RollbackDisposition::AlreadyMarkedForDeletion:
                error += "; newly created service was already marked for deletion";
                break;
            case RollbackDisposition::FailedOrUnknown:
                error += "; rollback deletion failed or its final state is unknown (Windows error ";
                error += std::to_string(outcome.rollbackError);
                error += "); the service may remain registered";
                break;
        }
    } catch (...) {
        error.clear();
    }
}

}  // namespace

InstallApi systemInstallApi() noexcept {
    return {&OpenSCManagerW, &CreateServiceW, &OpenServiceW, &QueryServiceConfigW,
            &ChangeServiceConfig2W, &DeleteService, &CloseServiceHandle, &GetModuleFileNameW,
            &GetLastError};
}

bool installServiceWithApi(const InstallApi& api, std::string& error, InstallOutcome* outcomeOut) {
    error.clear();
    InstallOutcome outcome;
    std::array<char, 256> exceptionMessage{};
    bool succeeded = false;

    try {
        if (!isComplete(api)) {
            setFailure(outcome, "service installation API table is incomplete", ERROR_INVALID_PARAMETER);
        } else {
            succeeded = runInstallTransaction(api, outcome);
        }
    } catch (const std::exception& exception) {
        outcome.caughtException = true;
        const char* message = exception.what();
        if (message) {
            size_t index = 0;
            for (; index + 1 < exceptionMessage.size() && message[index] != '\0'; ++index)
                exceptionMessage[index] = message[index];
        }
        if (!outcome.operation) {
            setFailure(outcome, "service installation threw a C++ exception", ERROR_GEN_FAILURE);
        }
    } catch (...) {
        outcome.caughtException = true;
        if (!outcome.operation) {
            setFailure(outcome, "service installation threw an unknown exception", ERROR_GEN_FAILURE);
        }
    }

    if (succeeded) {
        if (outcomeOut) *outcomeOut = outcome;
        return true;
    }

    formatError(outcome, exceptionMessage.data(), error);
    if (outcomeOut) *outcomeOut = outcome;
    return false;
}

} 
