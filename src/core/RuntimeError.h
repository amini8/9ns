#pragma once

#include <cstdint>
#include <string>
#include <utility>

namespace runtime_errors {

enum class Domain : std::uint8_t {
    Win32,
    Winsock,
    WinHttp,
};

enum class Category : std::uint8_t {
    PermissionDenied,
    NotFound,
    TimedOut,
    ConnectionRefused,
    ConnectionFailed,
    NetworkUnreachable,
    NameResolutionFailed,
    Unknown,
};


struct RuntimeError {
    Domain domain;
    Category category;
    std::uint32_t nativeCode;
    std::string diagnostic;
};

Category classifyNativeError(Domain domain, std::uint32_t nativeCode) noexcept;
RuntimeError fromNativeError(Domain domain, std::uint32_t nativeCode, std::string diagnostic = {});

}  // namespace runtime_errors
