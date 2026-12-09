# Security Policy

## Reporting a Vulnerability
Please open a private Security Advisory on `ShinraBanshouNoRyuushin/Versatile-Internet-Router-with-User-system-Stability-VIRUS` or contact the repository owner directly. Never post credentials, tokens, or sensitive `.ppx` profiles publicly.

## Security Architecture
- Zero custom Ring-0 kernel drivers (eliminates WFP `ALE_CONNECT_REDIRECT` / `Fecf` pool exhaustion).
- All local control and mixed proxy listeners bind strictly to `127.0.0.1` loopback.
- Bounded in-memory ring buffers prevent memory exhaustion under sustained connection bursts.
