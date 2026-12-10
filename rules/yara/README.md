# YARA rules

The `.yar` files in `windows/`, `linux/`, and `yara/` are file-content rules
synced from the server to agents via `GET /api/v1/rules/yara/bundle`.

## Scanner Backends

Sentinel agents evaluate these rules locally on dropped files, modified FIM
files, ZIP/nested-ZIP archives, and newly launched process binaries:

1. **YARA-X (`v1.25.0` C API)** — Primary engine on Windows (`yara_x_capi.dll`
   loaded dynamically with zero CGo via `pkg/agent/scanner/yarax_windows.go`)
   and optionally on Linux/Unix when built with `-tags yarax` (`yarax_cgo.go`).
   Supports full YARA-X syntax, regex, `xor`/`base64`, and modules (`pe`, `elf`,
   `math`, `hash`, `dotnet`).
2. **Pure-Go fallback (`RuleScanner`)** — Built-in zero-dependency evaluator
   used automatically when `yara_x_capi.dll` is not present or when
   `SENTINEL_YARA_ENGINE=purego` is set. Unsupported rules (e.g., module
   imports or regex strings) are skipped gracefully while keeping compatible
   rules active.
