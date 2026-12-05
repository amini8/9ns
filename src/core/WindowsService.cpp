#include "core/WindowsService.h"

#include <winsock2.h>
#include <windows.h>

#include <exception>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "core/Config.h"
#include "core/Engine.h"
#include "core/Logger.h"
#include "core/ProtectedDirectory.h"
#include "core/Text.h"
#include "core/WindowsServiceInstall.h"

namespace service {
namespace {

constexpr DWORD kServiceWaitHintMs = 30000;
constexpr DWORD kOperationTimeoutMs = 60000;
constexpr DWORD kPollIntervalMs = 200;

SERVICE_STATUS g_serviceStatus{};
SERVICE_STATUS_HANDLE g_statusHandle = nullptr;
HANDLE g_stopEvent = nullptr;
std::mutex g_statusMutex;

class ScHandle {
public:
    explicit ScHandle(SC_HANDLE handle = nullptr) : handle_(handle) {}
    ~ScHandle() {
        if (handle_) CloseServiceHandle(handle_);
    }
    ScHandle(const ScHandle&) = delete;
    ScHandle& operator=(const ScHandle&) = delete;
    ScHandle(ScHandle&& other) noexcept : handle_(other.handle_) { other.handle_ = nullptr; }
    ScHandle& operator=(ScHandle&& other) noexcept {
        if (this != &other) {
            if (handle_) CloseServiceHandle(handle_);
            handle_ = other.handle_;
            other.handle_ = nullptr;
        }
        return *this;
    }
    SC_HANDLE get() const { return handle_; }
    explicit operator bool() const { return handle_ != nullptr; }

private:
    SC_HANDLE handle_ = nullptr;
};

std::string errorText(const char* operation, DWORD code, const wchar_t* name = nullptr) {
    std::string result(operation);
    if (name && *name) result += " " + narrow(name);
    result += " (Windows error " + std::to_string(code) + ")";
    return result;
}

void publishStatus(DWORD state, DWORD errorCode = NO_ERROR, DWORD waitHint = 0) {
    std::lock_guard<std::mutex> lock(g_statusMutex);
    if (!g_statusHandle) return;
    g_serviceStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_serviceStatus.dwCurrentState = state;
    g_serviceStatus.dwWin32ExitCode = errorCode;
    g_serviceStatus.dwServiceSpecificExitCode = errorCode == ERROR_SERVICE_SPECIFIC_ERROR ? 1 : 0;
    g_serviceStatus.dwWaitHint = waitHint;
    if (state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING) {
        ++g_serviceStatus.dwCheckPoint;
        g_serviceStatus.dwControlsAccepted = 0;
    } else {
        g_serviceStatus.dwCheckPoint = 0;
        g_serviceStatus.dwControlsAccepted = state == SERVICE_RUNNING
            ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
            : 0;
    }
    SetServiceStatus(g_statusHandle, &g_serviceStatus);
}

void releaseStopEvent(HANDLE event) {
    std::lock_guard<std::mutex> lock(g_statusMutex);
    if (g_stopEvent == event) g_stopEvent = nullptr;
    if (event) CloseHandle(event);
}

DWORD WINAPI serviceHandler(DWORD control, DWORD, LPVOID, LPVOID) {
    std::lock_guard<std::mutex> lock(g_statusMutex);
    switch (control) {
        case SERVICE_CONTROL_STOP:
        case SERVICE_CONTROL_SHUTDOWN:
            if (g_serviceStatus.dwCurrentState == SERVICE_STOPPED) return NO_ERROR;
            if (g_serviceStatus.dwCurrentState != SERVICE_STOP_PENDING) {
                g_serviceStatus.dwCurrentState = SERVICE_STOP_PENDING;
                g_serviceStatus.dwCheckPoint = 1;
                g_serviceStatus.dwWaitHint = kServiceWaitHintMs;
                g_serviceStatus.dwControlsAccepted = 0;
                if (g_statusHandle) SetServiceStatus(g_statusHandle, &g_serviceStatus);
            }
            if (g_stopEvent) SetEvent(g_stopEvent);
            return NO_ERROR;
        case SERVICE_CONTROL_INTERROGATE:
            if (g_statusHandle) SetServiceStatus(g_statusHandle, &g_serviceStatus);
            return NO_ERROR;
        default:
            return ERROR_CALL_NOT_IMPLEMENTED;
    }
}

VOID WINAPI serviceMain(DWORD, LPWSTR*) {
    const SERVICE_STATUS_HANDLE statusHandle = RegisterServiceCtrlHandlerExW(kServiceName, serviceHandler, nullptr);
    if (!statusHandle) return;
    {
        std::lock_guard<std::mutex> lock(g_statusMutex);
        g_statusHandle = statusHandle;
    }

    publishStatus(SERVICE_START_PENDING, NO_ERROR, kServiceWaitHintMs);
    HANDLE stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!stopEvent) {
        publishStatus(SERVICE_STOPPED, GetLastError());
        return;
    }
    {
        std::lock_guard<std::mutex> lock(g_statusMutex);
        g_stopEvent = stopEvent;
    }

    std::wstring dataDir;
    std::string dirError;
    if (!protected_runtime::ensureDataDirectory(dataDir, dirError)) {
        releaseStopEvent(stopEvent);
        publishStatus(SERVICE_STOPPED, ERROR_SERVICE_SPECIFIC_ERROR);
        return;
    }

    WSADATA wsa{};
    const int wsaResult = WSAStartup(MAKEWORD(2, 2), &wsa);
    if (wsaResult != 0) {
        releaseStopEvent(stopEvent);
        publishStatus(SERVICE_STOPPED, ERROR_SERVICE_SPECIFIC_ERROR);
        return;
    }

    std::unique_ptr<Logger> logger;
    std::unique_ptr<Engine> engine;
    std::string startupError;
    bool engineStarted = false;
    try {
        logger = std::make_unique<Logger>();
        logger->open(narrow(dataDir + L"\\" + protected_runtime::kServiceLogFileName), Logger::Level::Info);
        engine = std::make_unique<Engine>(*logger, narrow(dataDir + L"\\" + protected_runtime::kBackupFileName));
        engine->recoverSystemDns();
        const Config config = loadConfig(dataDir + L"\\" + protected_runtime::kConfigFileName);
        engine->start(config);
        engineStarted = true;
    } catch (const std::exception& exception) {
        startupError = exception.what();
        if (startupError.empty()) startupError = "service startup failed with an empty exception message";
    } catch (...) {
        startupError = "unknown exception during service startup";
    }

    if (!engineStarted) {
        if (logger) logger->log(Logger::Level::Error, "Service failed to start engine: " + startupError);
        if (engine) {
            try {
                engine->stop();
            } catch (...) {
            }
        }
        engine.reset();
        logger.reset();
        WSACleanup();
        releaseStopEvent(stopEvent);
        publishStatus(SERVICE_STOPPED, ERROR_SERVICE_SPECIFIC_ERROR);
        return;
    }

    publishStatus(SERVICE_RUNNING);
    WaitForSingleObject(stopEvent, INFINITE);
    publishStatus(SERVICE_STOP_PENDING, NO_ERROR, kServiceWaitHintMs);

    bool shutdownFailed = false;
    try {
        if (engine) engine->stop();
    } catch (const std::exception& exception) {
        shutdownFailed = true;
        if (logger) logger->log(Logger::Level::Error, "Service shutdown failed: " + std::string(exception.what()));
    } catch (...) {
        shutdownFailed = true;
        if (logger) logger->log(Logger::Level::Error, "Service shutdown failed with an unknown exception");
    }
    engine.reset();
    logger.reset();
    WSACleanup();
    releaseStopEvent(stopEvent);
    publishStatus(SERVICE_STOPPED, shutdownFailed ? ERROR_SERVICE_SPECIFIC_ERROR : NO_ERROR);
}

bool queryRawStatus(SC_HANDLE serviceHandle, SERVICE_STATUS_PROCESS& status, std::string& error,
                    const wchar_t* name) {
    DWORD needed = 0;
    if (!QueryServiceStatusEx(serviceHandle, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE*>(&status),
                              sizeof(status), &needed)) {
        error = errorText("cannot query service status for", GetLastError(), name);
        return false;
    }
    return true;
}

}  // namespace

int runService() {
    SERVICE_TABLE_ENTRYW table[] = {
        { const_cast<LPWSTR>(kServiceName), serviceMain },
        { nullptr, nullptr }
    };
    return StartServiceCtrlDispatcherW(table) ? 0 : 1;
}

bool installService(std::string& error) {
    error.clear();
    try {
        const detail::InstallApi api = detail::systemInstallApi();
        return detail::installServiceWithApi(api, error);
    } catch (const std::exception&) {
        error.clear();
        try {
            error = "service installation failed before rollback handling was available";
        } catch (...) {
            error.clear();
        }
        return false;
    } catch (...) {
        error.clear();
        try {
            error = "service installation failed with an unknown exception";
        } catch (...) {
            error.clear();
        }
        return false;
    }
}

bool queryStatus(const wchar_t* name, Status& status, std::string& error) {
    error.clear();
    status = {};
    if (!name || !*name) {
        error = "service name is empty";
        return false;
    }

    ScHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!manager) {
        error = errorText("cannot open Service Control Manager", GetLastError());
        return false;
    }
    ScHandle serviceHandle(OpenServiceW(manager.get(), name, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG));
    if (!serviceHandle) {
        const DWORD code = GetLastError();
        if (code == ERROR_SERVICE_DOES_NOT_EXIST) {
            status.state = State::NotInstalled;
            return true;
        }
        error = errorText("cannot inspect service", code, name);
        return false;
    }

    SERVICE_STATUS_PROCESS serviceStatus{};
    if (!queryRawStatus(serviceHandle.get(), serviceStatus, error, name)) return false;
    switch (serviceStatus.dwCurrentState) {
        case SERVICE_STOPPED: status.state = State::Stopped; break;
        case SERVICE_START_PENDING: status.state = State::StartPending; break;
        case SERVICE_RUNNING: status.state = State::Running; break;
        case SERVICE_STOP_PENDING: status.state = State::StopPending; break;
        case SERVICE_PAUSED: status.state = State::Paused; break;
        default: status.state = State::Other; break;
    }

    DWORD needed = 0;
    QueryServiceConfigW(serviceHandle.get(), nullptr, 0, &needed);
    if (needed == 0) {
        error = errorText("cannot read startup configuration for", GetLastError(), name);
        return false;
    }
    std::vector<BYTE> configBuffer(needed);
    auto* config = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(configBuffer.data());
    if (!QueryServiceConfigW(serviceHandle.get(), config, needed, &needed)) {
        error = errorText("cannot read startup configuration for", GetLastError(), name);
        return false;
    }
    switch (config->dwStartType) {
        case SERVICE_BOOT_START: status.startType = StartType::Boot; break;
        case SERVICE_SYSTEM_START: status.startType = StartType::System; break;
        case SERVICE_AUTO_START: status.startType = StartType::Automatic; break;
        case SERVICE_DEMAND_START: status.startType = StartType::Manual; break;
        case SERVICE_DISABLED: status.startType = StartType::Disabled; break;
        default: status.startType = StartType::Unknown; break;
    }
    return true;
}

bool startService(const wchar_t* name, std::string& error) {
    error.clear();
    if (!name || !*name) {
        error = "service name is empty";
        return false;
    }
    ScHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!manager) {
        error = errorText("cannot open Service Control Manager", GetLastError());
        return false;
    }
    ScHandle serviceHandle(OpenServiceW(manager.get(), name, SERVICE_START | SERVICE_QUERY_STATUS));
    if (!serviceHandle) {
        error = errorText("cannot open service", GetLastError(), name);
        return false;
    }

    const ULONGLONG deadline = GetTickCount64() + kOperationTimeoutMs;
    bool startRequested = false;
    while (GetTickCount64() < deadline) {
        SERVICE_STATUS_PROCESS status{};
        if (!queryRawStatus(serviceHandle.get(), status, error, name)) return false;
        if (status.dwCurrentState == SERVICE_RUNNING) return true;
        if (status.dwCurrentState == SERVICE_STOPPED) {
            if (startRequested) {
                error = errorText("service stopped before reaching RUNNING", status.dwWin32ExitCode, name);
                return false;
            }
            if (!StartServiceW(serviceHandle.get(), 0, nullptr)) {
                const DWORD code = GetLastError();
                if (code != ERROR_SERVICE_ALREADY_RUNNING) {
                    error = errorText("cannot start service", code, name);
                    return false;
                }
            }
            startRequested = true;
        } else if (status.dwCurrentState != SERVICE_START_PENDING && status.dwCurrentState != SERVICE_STOP_PENDING) {
            error = "service " + narrow(name) + " is in a state that cannot be started";
            return false;
        }
        Sleep(kPollIntervalMs);
    }
    error = errorText("timed out waiting for service to start", ERROR_TIMEOUT, name);
    return false;
}

bool stopService(const wchar_t* name, std::string& error) {
    error.clear();
    if (!name || !*name) {
        error = "service name is empty";
        return false;
    }
    ScHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!manager) {
        error = errorText("cannot open Service Control Manager", GetLastError());
        return false;
    }
    ScHandle serviceHandle(OpenServiceW(manager.get(), name, SERVICE_STOP | SERVICE_QUERY_STATUS));
    if (!serviceHandle) {
        const DWORD code = GetLastError();
        if (code == ERROR_SERVICE_DOES_NOT_EXIST) return true;
        if (code == ERROR_SERVICE_MARKED_FOR_DELETE) {
            const ULONGLONG deletionDeadline = GetTickCount64() + kOperationTimeoutMs;
            while (GetTickCount64() < deletionDeadline) {
                ScHandle queryHandle(OpenServiceW(manager.get(), name, SERVICE_QUERY_STATUS));
                if (!queryHandle && GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST) return true;
                if (queryHandle) {
                    SERVICE_STATUS_PROCESS pendingStatus{};
                    if (!queryRawStatus(queryHandle.get(), pendingStatus, error, name)) return false;
                    if (pendingStatus.dwCurrentState == SERVICE_STOPPED) return true;
                } else if (GetLastError() != ERROR_SERVICE_MARKED_FOR_DELETE) {
                    error = errorText("cannot inspect service pending deletion", GetLastError(), name);
                    return false;
                }
                Sleep(kPollIntervalMs);
            }
            error = errorText("timed out waiting for service deletion", ERROR_TIMEOUT, name);
            return false;
        }
        error = errorText("cannot open service", code, name);
        return false;
    }

    const ULONGLONG deadline = GetTickCount64() + kOperationTimeoutMs;
    bool stopRequested = false;
    while (GetTickCount64() < deadline) {
        SERVICE_STATUS_PROCESS status{};
        if (!queryRawStatus(serviceHandle.get(), status, error, name)) return false;
        if (status.dwCurrentState == SERVICE_STOPPED) return true;
        if (status.dwCurrentState == SERVICE_START_PENDING || status.dwCurrentState == SERVICE_STOP_PENDING) {
            Sleep(kPollIntervalMs);
            continue;
        }
        if (!stopRequested) {
            SERVICE_STATUS ignored{};
            if (ControlService(serviceHandle.get(), SERVICE_CONTROL_STOP, &ignored)) {
                stopRequested = true;
            } else {
                const DWORD code = GetLastError();
                if (code == ERROR_SERVICE_NOT_ACTIVE) continue;
                if (code == ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
                    Sleep(kPollIntervalMs);
                    continue;
                }
                error = errorText("cannot stop service", code, name);
                return false;
            }
        }
        Sleep(kPollIntervalMs);
    }
    error = errorText("timed out waiting for service to stop", ERROR_TIMEOUT, name);
    return false;
}

bool setAutomaticStart(const wchar_t* name, bool enabled, std::string& error) {
    error.clear();
    if (!name || !*name) {
        error = "service name is empty";
        return false;
    }
    ScHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!manager) {
        error = errorText("cannot open Service Control Manager", GetLastError());
        return false;
    }
    ScHandle serviceHandle(OpenServiceW(manager.get(), name, SERVICE_CHANGE_CONFIG));
    if (!serviceHandle) {
        error = errorText("cannot open service", GetLastError(), name);
        return false;
    }
    // Disabling automatic startup leaves the service manually startable. Setting
    // SERVICE_DISABLED would unexpectedly prevent an explicit user start.
    const DWORD startType = enabled ? SERVICE_AUTO_START : SERVICE_DEMAND_START;
    if (!ChangeServiceConfigW(serviceHandle.get(), SERVICE_NO_CHANGE, startType, SERVICE_NO_CHANGE,
                              nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr)) {
        error = errorText(enabled ? "cannot enable automatic startup for" : "cannot switch to manual startup for",
                          GetLastError(), name);
        return false;
    }
    return true;
}

bool uninstallService(std::string& error) {
    error.clear();
    if (!stopService(kServiceName, error)) return false;

    ScHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!manager) {
        error = errorText("cannot open Service Control Manager", GetLastError());
        return false;
    }
    ScHandle serviceHandle(OpenServiceW(manager.get(), kServiceName, DELETE));
    if (!serviceHandle) {
        const DWORD code = GetLastError();
        if (code == ERROR_SERVICE_DOES_NOT_EXIST || code == ERROR_SERVICE_MARKED_FOR_DELETE) return true;
        error = errorText("cannot open service for deletion", code, kServiceName);
        return false;
    }
    if (!DeleteService(serviceHandle.get())) {
        const DWORD code = GetLastError();
        if (code == ERROR_SERVICE_MARKED_FOR_DELETE) return true;
        error = errorText("cannot delete service", code, kServiceName);
        return false;
    }
    return true;
}

}  // namespace service
