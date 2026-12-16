<div align="center">
  <img src="docs/assets/hero-banner.webp" alt="VIRUS Router" width="100%" />
  <br /><br />
  <a href="https://github.com/ShinraBanshouNoRyuushin/Versatile-Internet-Router-with-User-system-Stability-VIRUS/releases/latest"><img src="https://img.shields.io/github/v/release/ShinraBanshouNoRyuushin/Versatile-Internet-Router-with-User-system-Stability-VIRUS?style=flat-square&color=F59E0B" alt="Release" /></a>
  <img src="https://img.shields.io/badge/C%2B%2B-23-00599C?style=flat-square" alt="C++23" />
  <img src="https://img.shields.io/badge/Kernel_Drivers-0_(User--Space)-10B981?style=flat-square" alt="Zero Kernel Drivers" />
  <img src="https://img.shields.io/badge/Tests-963%2F963_PASS-22C55E?style=flat-square" alt="Tests" />
  <a href="LICENSE"><img src="https://img.shields.io/github/license/ShinraBanshouNoRyuushin/Versatile-Internet-Router-with-User-system-Stability-VIRUS?style=flat-square" alt="License" /></a>
  <br /><br />
  <p><b>Proxifier-grade per-app traffic routing for Windows—powered by user-space sing-box + gVisor TUN with zero kernel drivers.</b></p>
  <p><a href="https://github.com/ShinraBanshouNoRyuushin/Versatile-Internet-Router-with-User-system-Stability-VIRUS/releases/latest">Download Latest</a> · <a href="https://shinrabanshounoryuushin.github.io/projects/Versatile-Internet-Router-with-User-system-Stability-VIRUS/">Project Page</a> · <a href="https://github.com/ShinraBanshouNoRyuushin/Versatile-Internet-Router-with-User-system-Stability-VIRUS/tree/old-versions">Archive</a></p>
</div>

<div align="center">
  <img src="docs/assets/demo.gif" alt="VIRUS Router Live Demo" width="88%" />
</div>

## Why this exists

Traditional Windows proxy routers install custom WFP kernel drivers that leak `Fecf` non-paged pool memory or BSOD on Windows updates. VIRUS keeps 100% of packet routing in user space via `sing-box` + `gVisor TUN`, imports standard Proxifier `.ppx` XML profiles directly, and integrates GreenDPI SNI splitting and encrypted DNS (DoH/DoT) in one native Win32 C++23 UI.

## Quick Install

```powershell
$r = Invoke-RestMethod "https://api.github.com/repos/ShinraBanshouNoRyuushin/Versatile-Internet-Router-with-User-system-Stability-VIRUS/releases/latest"
$a = $r.assets | Where-Object { $_.name -like "*Win64.zip" } | Select-Object -First 1
Invoke-WebRequest $a.browser_download_url -OutFile "$env:TEMP\virus.zip"
Expand-Archive "$env:TEMP\virus.zip" "$env:LOCALAPPDATA\VIRUS" -Force
```

## Specs & Capabilities

| Area | Details |
| --- | --- |
| Routing core | User-space `sing-box` + `gVisor` TUN (`0` custom WFP drivers) |
| Profile format | Native Proxifier v4 `.ppx` XML import/export + per-process icons |
| Sing-box tuning | All `107` parameters exposed with inline `?` documentation |
| Built-in DPI bypass | Full GreenDPI/GreenTunnel integration + DoH / DoT / Strict DNS |
| Privilege control | `Admin` / `SYSTEM` / `TrustedInstaller` tri-slider + Tray minimize/close |
| Test coverage | `963/963` C++23 unit tests · `107/107` sing-box config matrix |

## Screenshots

| Active Routing & Per-Process Icons | Adapter & GreenDPI Settings |
| :---: | :---: |
| ![Active Routing](docs/assets/screenshots/01_main_active_routing.png) | ![Adapter Settings](docs/assets/screenshots/02_adapter_greendpi_settings.png) |
| **Sing-box TUN & Live Log** | **Privilege Tri-Slider** |
| ![Sing-box TUN](docs/assets/screenshots/03_singbox_config_tun.png) | ![Privilege Tri-Slider](docs/assets/screenshots/04_privilege_trislider_system.png) |

<details>
<summary><b>Build from Source & Version History</b></summary>

```powershell
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
```

- [CHANGELOG.md](CHANGELOG.md) · [Old Versions](https://github.com/ShinraBanshouNoRyuushin/Versatile-Internet-Router-with-User-system-Stability-VIRUS/tree/old-versions) · Licensed under [MIT](LICENSE).
</details>
