# CI Run Error Ledger — VIRUS

Tracks every failed GitHub Actions CI/LBBDSA run with exact root cause, fix commit, and permanent prevention rule (per Control Division Engineering Gate).

| Date (UTC) | Run ID | Commit SHA | Failing Step | Exact Root Cause | Fix & Prevention Rule |
|---|---|---|---|---|---|
| 2026-12-15 | [49647279081](https://github.com/ShinraBanshouNoRyuushin/Versatile-Internet-Router-with-User-system-Stability-VIRUS/actions/runs/49647279081) | `a052613f3864` | Step 10: `Execute Live Windows VM LBBDSA` (`tests/lbbdsa_windows_harness.py:383`) | `log_ok` at line 369 hardcoded `"VIRUS v1.6.0 started"` while `VIRUS_VERSION` was bumped to `1.6.1` (`virus_live.log` had 73 valid lines). Static audit of the harness also caught 3 latent bugs in the new v1.6.1 live checks: undefined `http_get_json` (instead of `ctrl_api`) in Checks A/D and a premature loop break in Check D (`post_sleep_resume_recovery_live`) before `singbox_pid` rotated. | Derive `expected_ver` dynamically from `src/version.hpp` (`VIRUS_VERSION`) in `lbbdsa_windows_harness.py` (never hardcode version literals in test harnesses), use `ctrl_api()` uniformly, and wait for `singbox_pid != pid_before` in Check D. |
