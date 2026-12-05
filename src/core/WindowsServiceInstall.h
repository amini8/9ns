#pragma once

#include <string>
#include <windows.h>

namespace service::detail {

struct InstallApi {
    decltype(&OpenSCManagerW) openScManager = nullptr;
    decltype(&CreateServiceW) createService = nullptr;
    decltype(&OpenServiceW) openService = nullptr;
    decltype(&QueryServiceConfigW) queryServiceConfig = nullptr;
    decltype(&ChangeServiceConfig2W) changeServiceConfig2 = nullptr;
    decltype(&DeleteService) deleteService = nullptr;
    decltype(&CloseServiceHandle) closeServiceHandle = nullptr;
    decltype(&GetModuleFileNameW) getModuleFileName = nullptr;
    decltype(&GetLastError) getLastError = nullptr;
};

enum class RollbackDisposition {
    NotNeeded,
    DeleteRequested,
    AlreadyMarkedForDeletion,
    FailedOrUnknown
};


struct InstallOutcome {
    bool succeeded = false;
    bool caughtException = false;
    const char* operation = nullptr; 
    DWORD operationError = ERROR_SUCCESS;
    RollbackDisposition rollback = RollbackDisposition::NotNeeded;
    DWORD rollbackError = ERROR_SUCCESS;
};

InstallApi systemInstallApi() noexcept;

bool installServiceWithApi(const InstallApi& api, std::string& error,
                           InstallOutcome* outcome = nullptr);

}  
