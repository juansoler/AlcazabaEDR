# YARA rules

The `.yar` files in `windows/`, `linux/`, and `yara/` are file-content rules
synced from the server to agents via `GET /api/v1/rules/yara/bundle`.

## Active Rule Corpora

1. **Elastic Security (`elastic/protections-artifacts`) + local rules**
   - `rules/yara/`: cross-platform rules (33 rules).
   - `rules/windows/`: Windows malware, wipers, hacktools, and BYOVD drivers (1,038 rules).
   - `rules/linux/`: Linux backdoors, cryptominers, exploits, and trojans (870 rules).
2. **YARA Forge Core (`YARAHQ/yara-forge`)**
   - `rules/yara/yaraforge/yara-rules-core.yar`: 5,074 curated, deduplicated,
     low-false-positive rules aggregated from 33 public repositories (including
     `Neo23x0/signature-base`, ESET, Mandiant, Malpedia, etc.) with zero overlap
     with Elastic Security.
   - Refresh with `./scripts/sync_yara_rules.ps1` (Windows) or
     `./scripts/sync_yara_rules.sh` (Linux/macOS; `make sync-yara-rules`).

## Scanner Backends

Sentinel agents evaluate these rules locally on dropped files, modified FIM
files, ZIP/nested-ZIP archives, and newly launched process binaries:

1. **YARA-X (`v1.25.0` C API)** — Primary engine on Windows (`yara_x_capi.dll`
   loaded dynamically with zero CGo via `pkg/agent/scanner/yarax_windows.go`)
   and optionally on Linux/Unix when built with `-tags yarax` (`yarax_cgo.go`).
   Supports full YARA-X syntax, regex, `xor`/`base64`, and modules (`pe`, `elf`,
   `math`, `hash`, `dotnet`), compiling the full ~6,145-rule Windows corpus.
2. **Pure-Go fallback (`RuleScanner`)** — Built-in zero-dependency evaluator
   used automatically when `yara_x_capi.dll` is not present or when
   `SENTINEL_YARA_ENGINE=purego` is set. Skips monolithic bundles (`> 1 MiB`)
   and unsupported syntax gracefully while keeping compatible rules active.
