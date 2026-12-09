#pragma once
#include <cstdint>
#include <cstddef>

namespace virus {

inline constexpr const char* VIRUS_VERSION = "1.2.0";
inline constexpr const wchar_t* VIRUS_VERSION_W = L"1.2.0";
inline constexpr const char* VIRUS_APP_TITLE_A = "VIRUS — Versatile Internet Router with User-system Stability";
inline constexpr const wchar_t* VIRUS_APP_TITLE_W = L"VIRUS — Versatile Internet Router with User-system Stability";
inline constexpr const wchar_t* VIRUS_SHORT_NAME_W = L"VIRUS";
inline constexpr const char* VIRUS_TUN_NAME = "VIRUS-TUN";

inline constexpr uint16_t DEFAULT_LOCAL_PROXY_PORT = 10808;
inline constexpr uint16_t DEFAULT_SINGBOX_CLASH_PORT = 19090;
inline constexpr uint16_t DEFAULT_CONTROL_API_PORT = 19091;

// Bounded user-space caps — guarantees zero unbounded RAM growth
inline constexpr size_t MAX_CLOSED_CONNECTIONS = 2000;
inline constexpr size_t MAX_LOG_ENTRIES = 5000;
inline constexpr size_t TRAFFIC_HISTORY_SAMPLES = 180;

} // namespace virus
