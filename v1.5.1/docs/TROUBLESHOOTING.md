# VIRUS Troubleshooting & FAQ

## `VIRUS-TUN` Shows `TUN Standby (Needs Admin)`
- Ensure `VIRUS.exe` was launched with Administrator privileges (the embedded UAC manifest prompts automatically on double-click, or use **File → Restart as Administrator**).
- Confirm `wintun.dll` and `sing-box.exe` are in the same directory as `VIRUS.exe`.

## Bound Adapter Traffic Stopped (`[Kill Switch]` Engaged)
- When a rule uses `Direct via Adapter: <Adapter Name>` and that adapter disconnects, VIRUS intentionally switches that rule to `Block` (`[Kill Switch]`) to prevent IP leaks onto your default NIC. Reconnect the adapter to restore traffic automatically.

## Collecting Logs for Bug Reports
- `virus_live.log` is enabled by default in the application folder. Redact any private proxy credentials or hostnames before attaching log excerpts to a [Bug Report](https://github.com/ShinraBanshouNoRyuushin/Versatile-Internet-Router-with-User-system-Stability-VIRUS/issues/new/choose).
