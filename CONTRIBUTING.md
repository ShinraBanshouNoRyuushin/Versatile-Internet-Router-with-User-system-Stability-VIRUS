# Contributing to VIRUS (Versatile Internet Router with User-system Stability)

Contributions, bug reports, `.ppx` compatibility fixes, and performance improvements are welcome.

## Development Standards

- **Language & Toolchain:** Modern **C++23** targeting native Win64 (`x86_64-w64-mingw32-g++`), statically linked (`-static -static-libgcc -static-libstdc++`) with **zero custom WFP kernel drivers** and zero non-system runtime DLL dependencies (only bundled `sing-box.exe` + signed `wintun.dll`).
- **Verification (LBBDSA):** Every pull request must pass the GitHub Actions `windows-latest` CI workflow with **0 warning/error annotations**:
  1. Native Windows compilation of `VIRUS.exe` (`-Wall -Wextra`) with 0 errors and 0 warnings.
  2. Native Windows unit test suite (`test_virus_core.exe`, 100% PASS).
  3. Live Windows VM LBBDSA harness (`tests/lbbdsa_windows_harness.py`) verifying `VIRUS-TUN` activation, `0` custom WFP kernel drivers, zero-restart hot-shifting, 40-connection burst stability (RAM/Handles/GDI/USER), `virus_settings.ini` + `virus_live.log` persistence, and video-first MP4 + PNG GUI screenshots.
- **No Secrets:** Never commit personal `.ppx` profiles containing credentials, `virus_live.log`, `virus_settings.ini`, or API tokens.
