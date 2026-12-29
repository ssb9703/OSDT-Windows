# OSDT — Open Source Diagnostic Triage

**OSDT** is a read-only, edge-first OS diagnostic preprocessor, evidence dossier generator, and optional local LLM utility agent for **Windows** (**macOS support coming soon** — collector scaffold is included in source, not yet tested on live macOS hardware).

> **Governing principle:** Raw OS evidence remains immutable. Deterministic processing classifies and correlates it. An optional local edge model (such as **Gemma 4 E4B** via `llama.cpp`) may improve plain-language presentation and select approved verification questions. Neither may silently alter underlying source facts.

Instead of running an always-on background daemon or dumping megabytes of raw logs into an LLM, OSDT runs **on demand** against the diagnostic logs Windows and macOS already persist to disk, reduces and correlates them deterministically, and produces:

1. An offline, single-file, 5-tab **OSDT Dossier** (`report.html`) with inline SVG charts and strictly `READ_ONLY` verification commands.
2. A versioned, SHA-256-verified, privacy-gated **Portable Escalation Dossier** (`escalation/` + `escalation.zip`) ready for human review or optional escalation to any OpenAI-compatible model endpoint.

---

## Core Design Principles

- **No background daemon:** Windows (`Event Logs`, `WER`, `Reliability Monitor`, `Defender`, `CBS.log`, `Get-WindowsUpdateLog`, `Get-PhysicalDisk`) already records diagnostic history natively. Run OSDT whenever you want a checkup. *(macOS native log collection is planned / coming soon.)*
- **Strictly read-only:** Never modifies registry keys, clears event logs, repairs packages, restarts services, or executes shell commands. Every suggested verification command passes an adversarially tested `READ_ONLY` allowlist filter.
- **Zero mandatory dependencies:** Runs on standard Python 3.11+ (`tomllib`, `sqlite3`, `urllib.request`, `unittest`, inline pure-Python SVG charts, built-in Drain template miner).
- **Immutable raw evidence & auditable transformations:** `collection.json` is never overwritten during reprocessing. Normalized observations preserve `raw_snapshot` values alongside an explicit `transformations` trail (`field`, `raw`, `normalized`, `rule`, `ruleset_version`).
- **Evidence separated from hypotheses:** Canonical summaries state only evidence-backed observations (counts, sources, error codes, lifecycle states). Unconfirmed diagnostic possibilities are displayed separately, and `root_cause_status` stays `Unknown` unless independently established.
- **Constrained edge utility LLM (optional):** When enabled, OSDT spawns `llama-server` on loopback (`127.0.0.1`) on demand and shuts it down immediately after inference. Gemma 4 E4B operates strictly as a **non-authoritative utility agent** (plain-English rewriter, evidence quality auditor, approved question selector, semantic normalizer)—never a root-cause diagnostician. Every rewrite is post-validated for entity preservation, numeric/code fidelity, causal-speculation rejection, and root-cause uncertainty; violations fall back to deterministic canonical text automatically.
- **Zero-token fast path:** On clean systems within baseline, the gatekeeper exits without loading a local model.
- **Fail-closed privacy gate & auditable validation:** Every export scans all output files for residual PII/secrets, executes a full-ZIP seeded privacy fixture self-test, and writes auditable execution artifacts (`escalation/validation/*.json`) verified by SHA-256 hashes in `manifest.json`.
- **Optional generic MCP hooks:** Connect any local stdio or HTTP MCP server via your gitignored `osdt.local.toml` (for fuzzy deduplication, DBSCAN outlier detection, association rule mining, or error-code lookup) while keeping OSDT 100% standalone out of the box.

---

## Quick Start

### 1. Configure locally (optional)

OSDT works out of the box with zero configuration for deterministic runs. To wire a local `llama-server` GGUF model, custom MCP hooks, or an escalation endpoint, copy the public template to a gitignored local config:

```bash
cp config.example.toml osdt.local.toml
```

Edit `osdt.local.toml` to point `edge_llm.model_path` to your local GGUF model (e.g. `gemma-4-E4B-it-Q4_0.gguf`). Never store API keys in TOML files—OSDT rejects plaintext `api_key` fields and reads escalation keys exclusively from environment variables (default: `OSDT_ESCALATION_API_KEY`).

### 2. Check your environment

```bash
python -m osdt check-env
```

Reports OS version, elevation / Full Disk Access status, `llama-server` binary discovery, model path check, configured MCP hooks, and escalation endpoint settings.

### 3. Run an offline synthetic demo

Works on any OS with no elevation and no LLM required:

```bash
python -m osdt demo --os windows --scenario incident --open
python -m osdt demo --os macos --scenario incident --open
python -m osdt demo --os windows --scenario healthy
```

### 4. Run live read-only diagnostic triage

- **Windows (Supported & Tested):** Open an elevated PowerShell prompt (*Run as Administrator*) for full read-only access to WER, Defender, Reliability Monitor, Windows Update, and conditional `CBS.log` / `Get-WindowsUpdateLog` (or pass `--allow-partial` for non-elevated partial collection).
- **macOS (Coming Soon — Untested on Live Macs):** A read-only macOS collector scaffold (`osdt/collectors/macos.py`) and synthetic macOS demo (`--os macos`) exist in the codebase, but live macOS collection has not yet been tested on macOS hardware.

```bash
# Deterministic dossier + on-demand local Gemma 4 E4B utility pass (if anomalies cross threshold)
python -m osdt run --days 14 --open

# Deterministic Evidence Dossier only (0 LLM tokens)
python -m osdt run --days 14 --no-llm --open

# Choose plain-language wording mode for the optional local utility agent
python -m osdt run --days 14 --tone beginner   # beginner | technical | escalation

# Opt in to official vendor API lookup (Microsoft Learn) for unrecognized error codes
python -m osdt run --days 14 --lookup-codes
```

### 5. Reprocess a saved capture without re-collecting

Raw `collection.json` is strictly immutable during reprocessing:

```bash
# Reprocess deterministically (0 LLM tokens by default)
python -m osdt reprocess runs/<run_id> --open

# Reprocess while reusing and re-validating the saved triage.json
python -m osdt reprocess runs/<run_id> --reuse-triage --open

# Reprocess and invoke the local edge LLM fresh
python -m osdt reprocess runs/<run_id> --with-llm --open
```

### 6. Independently verify `escalation.zip`

Verify integrity, schemas, cross-file evidence IDs, validation artifacts, SHA-256 hashes, and privacy across all ZIP members before sharing externally:

```bash
python -m osdt verify-zip runs/<run_id>/escalation.zip
```

### 7. Optional: Escalate to a larger OpenAI-compatible model

```bash
# Set API key in environment (never in config files)
# PowerShell: $env:OSDT_ESCALATION_API_KEY = "sk-..."
# bash/zsh:   export OSDT_ESCALATION_API_KEY="sk-..."

python -m osdt escalate runs/<run_id>
python -m osdt escalate runs/<run_id> --base-url https://api.openai.com/v1 --model gpt-4.1
```

`osdt escalate` enforces the privacy gate (`PrivacyGateError` if residual PII is detected) and writes `escalation_triage.json` without modifying canonical evidence.

### 8. Record human disposition feedback (stored separately from evidence)

```bash
python -m osdt feedback INC-6c6408062c confirmed --note "Verified DNS filter rule"
```

Allowed dispositions: `confirmed`, `false_positive`, `expected_behavior`, `unresolved`, `resolved`.

---

## CLI Flags & How They Affect Results and Reports

### Global Flag (applies to any command)

| Flag | Default | What it does | Impact on results & report |
| :--- | :--- | :--- | :--- |
| `--config <path>` | `osdt.local.toml` → `osdt.toml` → built-in defaults | Loads a specific TOML configuration file before running the subcommand. | Controls lookback default, redaction toggle (`redact_pii`), `llama-server` model/port/context, optional MCP hooks, and escalation endpoint settings. |

### `osdt run` — Live Read-Only Diagnostic Triage

| Flag | Default | What it does | Impact on results & report |
| :--- | :--- | :--- | :--- |
| `--days <N>` | Config `lookback_days` (`14`) | Sets the lookback window in days (`1–365`) for OS log queries and strict `EventTime` filtering. | Older events outside the window are excluded and counted in `stale_events_excluded` + **Collection & Filtering Notes**, keeping historical logs from inflating recent incident counts. |
| `--allow-partial` | Off (requires elevation on Windows) | Allows collection to proceed without Administrator elevation instead of exiting with a permission error. | Protected sources return `ACCESS_DENIED`, the **Collection-Quality Gate** marks `INCOMPLETE`, **Diagnostic Confidence** drops to `Low`, and OSDT refuses to emit a `NO SIGNIFICANT FINDINGS` verdict. |
| `--no-llm` | Off (LLM runs if gatekeeper triggers) | Disables local edge LLM inference completely (`0` tokens). | Skips spawning `llama-server`. All deterministic tables, charts, verified observations, gap-driven commands, and `escalation.zip` still generate in full; `Summary` uses the deterministic fallback and `gemma_output_validation` is marked `NOT_TESTED`. |
| `--force-llm` | Off | Forces local edge LLM invocation even when the zero-token gatekeeper sees a clean system. | Overrides the zero-token fast path so Gemma 4 E4B writes a plain-English summary even on a healthy run. Note: `--no-llm` takes precedence if both are passed. |
| `--no-mcp` | Off (uses configured hooks) | Disables all configured MCP hooks and forces built-in pure-Python preprocessing. | Uses built-in Drain template mining, median/MAD outlier detection, and Apriori co-occurrence instead of external MCP tools. **Optional MCP Hook Audit** in the Sources tab stays empty. |
| `--lookup-codes` | Off (offline tables only) | Opts in to querying Microsoft's official Learn API over HTTPS for unknown Windows hex error codes (never queries app-specific IDs). | Enriches unrecognized Windows HRESULT/NTSTATUS codes with official descriptions and clickable doc links in **Incident Bundles** and caches them in SQLite (`error_code_cache`) for offline reuse. |
| `--tone <mode>` | `beginner` | Selects the wording mode for the local Gemma 4 E4B utility reporter: `beginner`, `technical`, or `escalation`. | Changes only the wording style of the non-authoritative `Summary` and per-bundle utility rewrites (`beginner` = calm everyday language; `technical` = terse engineering phrasing; `escalation` = neutral forensic phrasing). **Never alters canonical facts, counts, error codes, or `findings.json`.** |
| `--open` | Off | Opens the generated `report.html` automatically in your default web browser when the run finishes. | UI convenience only; no effect on collected data or files written. |

### `osdt demo` — Synthetic Offline Demonstration

| Flag | Default | What it does | Impact on results & report |
| :--- | :--- | :--- | :--- |
| `--os <windows\|macos>` | `windows` | Chooses the synthetic OS fixture generator (`macos` uses synthetic demo data; live macOS support is coming soon). | Switches OS-specific event formats, error-code tables, stability calculation, and read-only verification commands (PowerShell vs. macOS Terminal). |
| `--scenario <incident\|healthy>` | `incident` | Chooses a multi-incident failure scenario or a clean baseline scenario. | `incident` produces correlated bundles, charts, and `INVESTIGATION RECOMMENDED`; `healthy` exercises the zero-token fast path and `NO SIGNIFICANT FINDINGS`. |
| `--with-llm` | Off (`0` tokens by default) | Invokes the local `llama-server` utility agent on the synthetic brief. | Populates `triage.json` and the non-authoritative utility rewrite cards in `report.html` (`gemma_output_validation: PASS` when successful). |
| `--no-mcp`, `--lookup-codes`, `--tone`, `--open` | Same as `run` | Same behavior as `osdt run`. | Same report and preprocessing effects as `osdt run`. |

### `osdt reprocess <run_dir>` — Re-Run Preprocessing & Rendering on Saved Evidence

> **Immutability guarantee:** `osdt reprocess` **never** overwrites `collection.json`. It re-runs deterministic normalization, correlation, reporting, and `escalation.zip` generation against the saved raw capture.

| Flag | Default | What it does | Impact on results & report |
| :--- | :--- | :--- | :--- |
| *(default, no LLM flag)* | Deterministic only | Rebuilds `brief.json`, `report.html`, `escalation/`, and `escalation.zip` without calling the local LLM. | `0` LLM tokens; `Summary` uses deterministic text and `gemma_output_validation` reports `NOT_TESTED`. |
| `--reuse-triage` | Off | Reuses the existing `triage.json` in `<run_dir>` and **re-validates** it against the latest utility-agent rules (entity preservation, counts, uncertainty, causal-claim blocking, and priority wording). | Refreshes `report.html` and `escalation.zip` in seconds without re-running `llama-server`, while automatically rejecting any cached rewrites that violate tightened validation rules and aligning rewrites by durable `incident_id`. |
| `--with-llm` | Off | Spawns `llama-server` and generates a fresh `triage.json` from the newly rebuilt brief. | Overrides `--reuse-triage` if both are passed; updates `Summary`, utility rewrites, audit flags, and approved question selections using the current `--tone`. |
| `--no-mcp`, `--lookup-codes`, `--tone`, `--open` | Same as `run` | Same behavior as `osdt run`. | Lets you compare built-in vs. MCP preprocessing or switch wording tones on identical raw evidence. |

### `osdt escalate <run_dir>` — Optional Larger-Model Escalation

| Flag | Default | What it does | Impact on results & report |
| :--- | :--- | :--- | :--- |
| `--base-url <url>` | Config `escalation_llm.base_url` | Overrides the OpenAI-compatible API endpoint URL for this escalation call. | Routes the privacy-audited dossier (`manifest`, `coverage`, `findings`, `evidence`) to your chosen endpoint without editing `osdt.local.toml`. |
| `--model <name>` | Config `escalation_llm.model` | Overrides the model name sent to the escalation endpoint. | Saves the external model's response to `runs/<run_dir>/escalation_triage.json`. **Never modifies canonical evidence or `findings.json`, and blocks automatically (`PrivacyGateError`) if `redaction_audit.json` flagged residual PII.** |

### `osdt feedback <incident_id> <disposition>` — Record Human Disposition

| Flag / Arg | Default | What it does | Impact on results & report |
| :--- | :--- | :--- | :--- |
| `<disposition>` | *(required)* | One of `confirmed`, `false_positive`, `expected_behavior`, `unresolved`, `resolved`. | Stored in SQLite (`incident_feedback`) strictly separate from immutable evidence; surfaces as a user-disposition badge on the matching `INC-*` bundle in future runs/reprocesses and inside `escalation.md` / `findings.json`. |
| `--note <text>` | `""` | Attaches up to 500 characters of operator context to the disposition. | Displayed alongside the disposition in `escalation.md` and `findings.json` so a reviewer or larger model sees what you already verified. |

### `osdt verify-zip <zip_path>` & `osdt check-env`

- **`osdt verify-zip <zip_path>`** takes no extra flags; it independently opens `escalation.zip`, executes all 12 integrity/schema/ID-resolution/SHA-256/privacy/consistency checks, prints a pass/fail summary, and exits `0` only if all 12 pass.
- **`osdt check-env`** respects global `--config` and performs a read-only environment check without creating a run directory or modifying state.

---

## Supported Native Sources

| Signal | Windows (Elevated Read-Only — Tested) | macOS (Coming Soon — Untested Scaffold) |
| :--- | :--- | :--- |
| **Crashes & Faults** | WER (`ReportArchive` / `ReportQueue` `Report.wer` filtered by actual `EventTime`), Kernel-Power `41`, BugCheck `1001`, WHEA `18/19`, Disk/NTFS `7/51/55`, SCM service failures `7000/7023/7031/7034` | `/Library/Logs/DiagnosticReports` & `~/Library/Logs/DiagnosticReports` (`.ips`, `.panic`, `.diag`) |
| **Boot / Performance** | `Microsoft-Windows-Diagnostics-Performance/Operational` (IDs `100–310`) | Scoped `log show --predicate`, `pmset -g log`, `vm_stat` |
| **Updates & Installs** | `WindowsUpdateClient/Operational` (`20/25/31`) + conditional error-bearing `Get-WindowsUpdateLog` & `CBS.log` slice | `/var/log/install.log`, `softwareupdate --history` |
| **Security & Live Snapshots** | `Microsoft-Windows-Windows Defender/Operational` (3-tier classification) + live `Get-MpComputerStatus` & `Get-PhysicalDisk` / `Get-Volume` | Scoped XProtect / Gatekeeper unified log predicate + `diskutil info /` / `df` |
| **Stability Trend** | `Win32_ReliabilityStabilityMetrics` & `Win32_ReliabilityRecords` (5-state package lifecycle) | Derived daily stability index from crash/panic/hang history |

Every collector reports an explicit 7-state status (`SUCCESS_WITH_EVENTS`, `SUCCESS_NO_EVENTS`, `SOURCE_UNAVAILABLE`, `ACCESS_DENIED`, `COLLECTION_FAILED`, `COLLECTION_TIMEOUT`, `UNSUPPORTED`). If any required source fails or is denied, the **Collection-Quality Gate** prevents OSDT from emitting a false healthy verdict.

---

## Run Outputs & Portable Escalation Dossier

Each run saves artifacts under `runs/<run_id>/`:

```text
runs/<run_id>/
├── collection.json          # Immutable raw collector output (never modified by reprocess)
├── brief.json               # Full deterministic DiagnosticBrief
├── brief_llm.json           # Compact token-efficient payload sent to optional edge LLM
├── triage.json              # Validated edge utility-agent output (non-authoritative)
├── report.html              # Offline 5-tab OSDT Dossier (inline SVG charts, strict CSP)
├── escalation.md            # Convenience copy of structured Escalation Markdown
├── escalation.zip           # Portable, SHA-256-verified escalation archive (blocked if PII gate fails)
└── escalation/
    ├── manifest.json        # Schema/ruleset/algo versions, readiness status, SHA-256 hashes
    ├── evidence.json        # Complete canonical observations (raw_snapshot + transformations + timestamps)
    ├── evidence_selected.json  # Labeled representative subset preserving first/latest/variants/recoveries
    ├── timeline.json        # Chronological UTC timeline (occurred vs observed vs generated)
    ├── coverage.json        # 7-state collector execution results, quality gate, diagnostic confidence
    ├── findings.json        # Deterministic findings ONLY (Gemma hypotheses intentionally excluded)
    ├── redaction_audit.json # Per-class scrub counts, residual scan, seeded fixture status, limitations
    ├── validation_manifest.json # Machine-readable PASS/FAIL/NOT_TESTED check index
    ├── escalation.md        # Structured 7-section escalation packet + larger-model prompt
    └── validation/          # Per-check auditable execution artifacts (assertions + input SHA-256)
        ├── raw_evidence_fidelity.json
        ├── canonical_claim_grounding.json
        ├── gemma_output_validation.json
        ├── privacy_redaction_fixtures.json
        └── escalation_schema_validation.json
```

---

## Overall Triage Status Vocabulary

OSDT derives the top-level dossier status from **incident priority, verification state, and collection coverage**—not raw severity alone:

- **`IMMEDIATE ACTION REQUIRED`** — Verified active `fix_now` incident (e.g., disabled security protection or critical hardware/storage alert).
- **`INVESTIGATION RECOMMENDED`** — Verified `check_soon` incidents or performance/stability regressions warranting verification.
- **`MONITORING RECOMMENDED`** — Only passive `monitor` or unverified references observed.
- **`INCOMPLETE COVERAGE`** — Required diagnostic sources failed or lacked permissions; health cannot be confirmed.
- **`NO SIGNIFICANT FINDINGS`** — All required collectors succeeded with no actionable faults or regressions.

---

## Optional Generic MCP Hooks

OSDT has zero dependency on any private MCP server. To optionally plug in your own local MCP server(s), configure `[mcp.servers.<name>]` and `[mcp.hooks]` in your gitignored `osdt.local.toml`:

```toml
[mcp.servers.my_analyzer]
transport = "stdio"
command = "/path/to/python"
args = ["/path/to/mcp_server.py"]
timeout_seconds = 30

[mcp.hooks]
fuzzy_dedupe = "my_analyzer:lsh_minhash_dedupe"
perf_outliers = "my_analyzer:cluster_dbscan"
co_occurrence = "my_analyzer:mine_association_rules"
```

Pass `--no-mcp` on any CLI command to force built-in pure-Python processing.

---

## Security & Privacy Controls

- **Subprocess safety:** All OS and MCP commands invoke argument lists with `shell=False` and explicit timeouts.
- **SQLite safety:** All queries in `osdt/storage.py` use bound parameters with deterministic connection cleanup.
- **Loopback-only edge inference:** `osdt/config.py` rejects non-loopback `edge_llm.host` addresses and refuses plaintext API keys in config files.
- **HTML/SVG safety:** All untrusted log strings are escaped with `html.escape(..., quote=True)` inside a strict `Content-Security-Policy` offline document.
- **Privacy gate:** Deterministic redaction scrubs Windows/macOS user paths, usernames/hostnames, SIDs, emails, non-loopback IPv4/MAC addresses, Bearer/Basic tokens, API secrets, and inline credentials. Export fails closed (`BLOCKED`, no ZIP written) if residual PII is detected or the seeded privacy fixture self-test fails. Because no regex redactor can guarantee detection of arbitrary free-text names or proprietary secrets, always inspect `escalation.zip` before sharing externally.

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```

The automated test suite (**81 tests**) covers parsers, Drain template mining, redaction & full-ZIP seeded privacy fixtures, error-code namespace gating, adversarial `READ_ONLY` command bypasses, raw immutability & transformation trails, signature algorithm versioning, timestamp semantics, Gemma entity/count/uncertainty/causal-claim validation, evidence-gap-driven command selection with 4-part explanations, end-to-end CLI flag verification, auditable validation artifacts, and independent 12-check `escalation.zip` verification (including tamper detection).

---

## Project Status

- **Windows — Ready for supervised diagnostic use & controlled external escalation testing:** Deterministic preprocessing, offline HTML **OSDT Dossier**, Gemma 4 E4B utility-agent integration, and SHA-256-verified `escalation.zip` export.
- **macOS — Coming soon:** Collector implementation (`osdt/collectors/macos.py`) is included as a scaffold and unit-tested with synthetic `.ips` fixtures, but has not yet been tested on live macOS machines.
- **Next milestones:** Live macOS validation, plus a multi-day live longitudinal monitoring study across independent real-world scan windows before enabling unattended early-warning alerts.

---

## License

MIT
