# Automated Source Delivery

Riskability supports two controlled delivery paths for external inventory and evidence sources alongside manual uploads and indexed Splunk searches:

1. **Monitored directory inbox (transport `directory`, sender command `file`)** — an upstream exporter or file-transfer job atomically drops a payload file (CSV, JSON, or NDJSON) and an immutable `<sequence>.ready.json` manifest into `$SPLUNK_HOME/var/lib/riskability/inbox/<source_id>/`.
2. **Authenticated HTTPS push (`push`)** — a remote collector or scheduled job sends a JSON batch over verified HTTPS to `POST /services/riskability/ingest` using `tools/riskability-send`.

`tools/riskability-send` is a standalone Python 3.9+ standard-library executable with no Splunk SDK or third-party dependencies. Copy it directly onto Linux, macOS, or Windows export hosts.

---

## Monitored Directory Inbox

### Fixed directory layout

Each file-delivered source uses a fixed directory derived from `$SPLUNK_HOME` (default `/opt/splunk`):

```text
$SPLUNK_HOME/var/lib/riskability/inbox/
└── <source_id>/
    ├── 1.csv
    ├── 1.ready.json
    ├── 2.json
    ├── 2.ready.json
    └── processed/
        ├── 1.csv
        └── 1.ready.json
```

### Security invariants

`riskability.source_inbox` enforces the following controls on every read and archive call:

- **Fixed root**: `<source_id>` must match `^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$` and cannot be `native-swinv`.
- **No symlinks**: symlinks at `inbox`, `<source_id>`, `processed`, `<sequence>.ready.json`, or any referenced data file are rejected (`O_NOFOLLOW` + `lstat` + `realpath` containment).
- **Regular files only**: FIFOs (named pipes), sockets, device nodes, directories, and hardlinked files (`st_nlink != 1` on POSIX) are rejected immediately without blocking (`O_NONBLOCK`).
- **Same-directory references only**: manifest `file` names cannot contain `/`, `\`, `:`, leading `.`, NUL bytes, or end with `.ready.json`.
- **Restrictive permissions**: `ensure_inbox()` creates directories with mode `0750` on POSIX, and world-writable (`o+w`) inbox directories are rejected.
- **Bounded reads**: every manifest, payload, and directory scan is strictly bounded before parsing.
- **Immutability**: ready manifests are named `<sequence>.ready.json` (canonical base-10 positive integer without leading zeros). Producers must stage files under hidden `.tmp.*` names in the same directory, `fsync`, and atomically publish `<sequence>.ready.json` last without overwriting an existing manifest.

### Manifest schema (`<sequence>.ready.json`)

| Field | Required for | Type & rules |
| --- | --- | --- |
| `schema_version` | Optional (CLI sets `1`) | Integer `1` |
| `source_id` | Optional (CLI always sets) | Must match `<source_id>` directory name |
| `sequence` | All modes | Integer `1..10^12`, must equal filename `<sequence>` |
| `batch_id` | All modes | Non-empty string (1–160 chars, no control chars) |
| `mode` | All modes | `"snapshot"`, `"delta"`, or `"heartbeat"` |
| `observed_at` | All modes | UTC epoch seconds (int/float) or ISO-8601 UTC timestamp, `<= now + 300s` |
| `format` | `snapshot`, `delta` | `"csv"`, `"json"`, or `"ndjson"` (forbidden on `heartbeat`) |
| `file` | `snapshot`, `delta` | Same-directory regular filename (forbidden on `heartbeat`) |
| `sha256` | `snapshot`, `delta` | 64-character hex SHA-256 of exact data file bytes |
| `size_bytes` | Optional (`snapshot`, `delta`) | Exact byte length of data file (`1..16777216`) |
| `complete` | `snapshot` (required `true`); `delta` (optional `true`) | Must be boolean `true` when present; `false` is rejected |
| `expected_count` | `snapshot` (required); `delta` (optional) | Integer `0..100000`, must equal parsed input row count |

#### Example manifests

Snapshot (CSV):

```json
{
  "schema_version": 1,
  "source_id": "cmdb-west",
  "sequence": 1,
  "batch_id": "cmdb-west-20261215-seq1",
  "mode": "snapshot",
  "observed_at": 1797364800,
  "format": "csv",
  "file": "1.csv",
  "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "size_bytes": 412,
  "complete": true,
  "expected_count": 2
}
```

Delta (JSON):

```json
{
  "schema_version": 1,
  "source_id": "cmdb-west",
  "sequence": 2,
  "batch_id": "cmdb-west-20261215-seq2",
  "mode": "delta",
  "observed_at": 1797368400,
  "format": "json",
  "file": "2.json",
  "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "size_bytes": 118
}
```

Heartbeat (no data file):

```json
{
  "schema_version": 1,
  "source_id": "cmdb-west",
  "sequence": 3,
  "batch_id": "cmdb-west-20261215-seq3",
  "mode": "heartbeat",
  "observed_at": 1797372000
}
```

### Python reader API (`riskability.source_inbox`)

| Function | Behavior |
| --- | --- |
| `inbox_root() -> str` | Returns `$SPLUNK_HOME/var/lib/riskability/inbox` (defaults to `/opt/splunk/var/lib/riskability/inbox`). |
| `ensure_inbox(source_id) -> str` | Securely creates and verifies `<inbox_root>/<source_id>/` and `<inbox_root>/<source_id>/processed/` (`0750`). |
| `read_next(source_id, sequence) -> Optional[dict]` | Returns a validated batch dict for **exact** `sequence`, or `None` if no manifest `>= sequence` is ready. Ignores older sequences (`< sequence`) left behind by a crash between commit and archive. Raises `ValueError` on sequence gaps, integrity failures, completeness mismatches, or filesystem security violations. |
| `acknowledge(source_id, batch) -> dict` | Atomically moves the committed batch's data file and `<sequence>.ready.json` into `processed/`. Safe to retry if a crash occurred before or during archiving. |

### Limits

| Limit | Value | Scope |
| --- | --- | --- |
| `MAX_BYTES` | 16 MiB (`16,777,216` bytes) | Payload data file (CSV, JSON, or NDJSON) |
| `MAX_RECORDS` | `100,000` | Input rows per batch |
| `MAX_MANIFEST_BYTES` | 64 KiB (`65,536` bytes) | `<sequence>.ready.json` manifest |
| `MAX_DIR_ENTRIES` | `10,000` | Maximum entries scanned in one source inbox |
| `MAX_SEQUENCE` | `10^12` | Maximum batch sequence integer |
| `MAX_BATCH_ID_LEN` | `160` chars | Maximum `batch_id` length |
| `MAX_REQUEST_BYTES` | 32 MiB | Total HTTPS push JSON envelope |
| `MAX_RESPONSE_BYTES` | 1 MiB | Maximum HTTPS push response body |

---

Use **Download sender and guides** on Data sources to get the portable kit. The examples below use the repository path. From the extracted kit, replace `tools/riskability-send` with `python3 riskability-send`. Grant the Splunk producer role the `riskability_ingest` capability. Keep source administration and API credential access restricted. Copy the generated source token before confirming the configuration. The server stores its digest.

## HTTPS Push Protocol (`/services/riskability/ingest`)

`riskability-send push` sends an HTTP `POST` request with `Content-Type: application/json` to `https://<splunk-host>:8089/services/riskability/ingest`.

### Request envelope

```json
{
  "source_id": "cmdb-west",
  "token": "<source-ingest-token>",
  "batch": {
    "mode": "snapshot",
    "sequence": 1,
    "batch_id": "cmdb-west-20261215-seq1",
    "observed_at": 1797364800,
    "format": "csv",
    "data": "kind,device_id,...",
    "complete": true,
    "expected_count": 2
  }
}
```

### Authentication & transport security

- **Source ingest token** (body `token`): supplied via `RISKABILITY_INGEST_TOKEN` or `--token-file /path/to/token` (`chmod 600`). Never accepted as a raw CLI flag so it does not appear in process listings.
- **Splunk authentication** (`Authorization` header, from environment):
  - `RISKABILITY_SPLUNK_TOKEN` (or `SPLUNK_AUTH_TOKEN` / `SPLUNK_TOKEN`) -> `Authorization: Bearer <token>`
  - `RISKABILITY_SPLUNK_SESSION_KEY` -> `Authorization: Splunk <key>`
  - `RISKABILITY_SPLUNK_USER` + `RISKABILITY_SPLUNK_PASSWORD` (or `SPLUNK_USERNAME` + `SPLUNK_PASSWORD`) -> `Authorization: Basic ...`
- **TLS verification**: `https://` only, TLS 1.2+ minimum, strict certificate and hostname verification (`CERT_REQUIRED`). Pass `--ca-file /path/to/ca.pem` (or `RISKABILITY_CA_FILE`) for internal/private CAs.
- **No redirects**: HTTP 3xx responses are immediately rejected so credentials and ingest tokens are never forwarded to another host.
- **No secret logging**: tokens, passwords, and base64 credentials are redacted from all error output and never printed to stdout or stderr.

### Expected response

```json
{
  "ok": true,
  "revision": "8f3c1e2a9b4d4a7180c5e6f1a2b3c4d5",
  "sequence": 1,
  "records": 2,
  "duplicate": false
}
```

When a client retries a timed-out request with the **same** `sequence` and `batch_id`, the endpoint responds with `"duplicate": true` without re-applying changes.

---

## CLI Examples (`tools/riskability-send`)

### File transport — all modes

**Full snapshot (CSV):**

```bash
export SPLUNK_HOME=/opt/splunk
tools/riskability-send file \
  --source-id cmdb-west \
  --mode snapshot \
  --sequence 1 \
  --input /var/exports/cmdb-west-20261215.csv \
  --complete \
  --expected-count 4520 \
  --batch-id cmdb-west-20261215-seq1 \
  --observed-at 2026-12-15T20:00:00Z
```

**Full snapshot (NDJSON) into an explicit inbox root:**

```bash
tools/riskability-send file \
  --inbox-root /opt/splunk/var/lib/riskability/inbox \
  --source-id cmdb-west \
  --mode snapshot \
  --sequence 2 \
  --input /var/exports/cmdb-west-20261216.ndjson \
  --format ndjson \
  --complete \
  --expected-count 4525 \
  --batch-id cmdb-west-20261216-seq2
```

**Incremental delta (JSON additions or explicit removals):**

```bash
tools/riskability-send file \
  --source-id cmdb-west \
  --mode delta \
  --sequence 3 \
  --input /var/exports/cmdb-west-delta-3.json \
  --batch-id cmdb-west-20261216-seq3 \
  --observed-at 2026-12-16T01:00:00Z
```

**Heartbeat (collector contact only, no data file):**

```bash
tools/riskability-send file \
  --source-id cmdb-west \
  --mode heartbeat \
  --sequence 4 \
  --batch-id cmdb-west-20261216-seq4 \
  --observed-at 2026-12-16T02:00:00Z
```

### HTTPS push transport — all modes

Set authentication via environment variables (or `--token-file`):

```bash
export RISKABILITY_URL="https://splunk-sh.internal:8089"
export RISKABILITY_CA_FILE="/etc/pki/riskability/splunk-ca.pem"
export RISKABILITY_SPLUNK_TOKEN="<splunk-bearer-token>"
# Source ingest token loaded from a 0600 file (or RISKABILITY_INGEST_TOKEN env var)
TOKEN_FILE="/etc/riskability/cmdb-west.token"
```

**Full snapshot (CSV):**

```bash
tools/riskability-send push \
  --source-id cmdb-west \
  --mode snapshot \
  --sequence 1 \
  --input /var/exports/cmdb-west-20261215.csv \
  --complete \
  --expected-count 4520 \
  --batch-id cmdb-west-20261215-seq1 \
  --token-file "$TOKEN_FILE"
```

**Incremental delta (NDJSON):**

```bash
tools/riskability-send push \
  --source-id cmdb-west \
  --mode delta \
  --sequence 2 \
  --input /var/exports/cmdb-west-delta-2.ndjson \
  --batch-id cmdb-west-20261215-seq2 \
  --token-file "$TOKEN_FILE"
```

**Heartbeat (Basic authentication example):**

```bash
RISKABILITY_SPLUNK_USER="svc_riskability_ingest" \
RISKABILITY_SPLUNK_PASSWORD="$(cat /etc/riskability/splunk.pass)" \
RISKABILITY_INGEST_TOKEN="$(cat /etc/riskability/cmdb-west.token)" \
tools/riskability-send push \
  --url "https://splunk-sh.internal:8089" \
  --ca-file "/etc/pki/riskability/splunk-ca.pem" \
  --source-id cmdb-west \
  --mode heartbeat \
  --sequence 3 \
  --batch-id cmdb-west-20261215-seq3
```

**Dry run (validate payload, row count, URL, CA file, and auth without sending):**

```bash
tools/riskability-send push \
  --source-id cmdb-west \
  --mode snapshot \
  --sequence 1 \
  --input /var/exports/cmdb-west-20261215.csv \
  --complete \
  --expected-count 4520 \
  --token-file "$TOKEN_FILE" \
  --dry-run
```

---

## Scheduled Export Examples

### Linux (`cron` + `flock` with sequence persistence)

Keep a per-source sequence counter and run under an exclusive lock so overlapping cron runs cannot produce duplicate sequences:

```bash
#!/usr/bin/env bash
set -euo pipefail

SOURCE_ID="cmdb-west"
STATE_DIR="/var/lib/riskability-export/${SOURCE_ID}"
SEQ_FILE="${STATE_DIR}/sequence"
LOCK_FILE="${STATE_DIR}/export.lock"
EXPORT_FILE="${STATE_DIR}/latest.csv"

mkdir -p "$STATE_DIR"
exec 9>"$LOCK_FILE"
flock -n 9 || { echo "Export already running" >&2; exit 0; }

LAST_SEQ=$(cat "$SEQ_FILE" 2>/dev/null || echo 0)
NEXT_SEQ=$((LAST_SEQ + 1))
RUN_TS=$(date -u +%Y-%m-%dT%H:%M:%SZ)
BATCH_ID="${SOURCE_ID}-seq${NEXT_SEQ}-$(date -u +%Y%m%dT%H%M%SZ)"

# 1. Run your upstream exporter and capture its authoritative row count.
#    Abort if pagination or upstream export did not finish cleanly.
ROW_COUNT=$(/usr/local/bin/export-cmdb-west --out "$EXPORT_FILE")

if [ "$ROW_COUNT" -gt 0 ]; then
  # 2a. Deliver verified full snapshot (use 'file' or 'push' as appropriate).
  /usr/local/bin/riskability-send push \
    --url "https://splunk-sh.internal:8089" \
    --ca-file "/etc/pki/riskability/splunk-ca.pem" \
    --token-file "/etc/riskability/${SOURCE_ID}.token" \
    --source-id "$SOURCE_ID" \
    --mode snapshot \
    --sequence "$NEXT_SEQ" \
    --input "$EXPORT_FILE" \
    --complete \
    --expected-count "$ROW_COUNT" \
    --batch-id "$BATCH_ID" \
    --observed-at "$RUN_TS"
else
  # 2b. No new export data; send collector heartbeat if inventory already exists.
  /usr/local/bin/riskability-send push \
    --url "https://splunk-sh.internal:8089" \
    --ca-file "/etc/pki/riskability/splunk-ca.pem" \
    --token-file "/etc/riskability/${SOURCE_ID}.token" \
    --source-id "$SOURCE_ID" \
    --mode heartbeat \
    --sequence "$NEXT_SEQ" \
    --batch-id "$BATCH_ID" \
    --observed-at "$RUN_TS"
fi

# 3. Advance local sequence counter only after delivery succeeds.
printf '%s\n' "$NEXT_SEQ" > "${SEQ_FILE}.tmp"
mv -f "${SEQ_FILE}.tmp" "$SEQ_FILE"
```

Cron entry (hourly at minute 15, secrets sourced from a root/service-only env file):

```cron
15 * * * * . /etc/riskability/push.env && /usr/local/bin/run-cmdb-export.sh >> /var/log/riskability-export.log 2>&1
```

### Windows (PowerShell + Task Scheduler)

```powershell
$ErrorActionPreference = "Stop"

$SourceId   = "intune-emea"
$StateDir   = "C:\ProgramData\RiskabilityExport\$SourceId"
$SeqFile    = Join-Path $StateDir "sequence.txt"
$ExportFile = Join-Path $StateDir "export.json"

New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
$LastSeq = if (Test-Path $SeqFile) { [int64](Get-Content $SeqFile -Raw).Trim() } else { 0 }
$NextSeq = $LastSeq + 1
$BatchId = "$SourceId-seq$NextSeq-$(Get-Date -Format 'yyyyMMddTHHmmssZ' -AsUTC)"
$ObsAt   = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")

# Produce complete export and capture authoritative count from upstream tool
$RowCount = & C:\Scripts\Export-IntuneInventory.ps1 -OutFile $ExportFile

$env:RISKABILITY_URL          = "https://splunk-sh.internal:8089"
$env:RISKABILITY_CA_FILE      = "C:\ProgramData\RiskabilityExport\splunk-ca.pem"
$env:RISKABILITY_SPLUNK_TOKEN = (Get-Content "C:\ProgramData\RiskabilityExport\splunk.token" -Raw).Trim()

python C:\Scripts\riskability-send push `
  --source-id $SourceId `
  --mode snapshot `
  --sequence $NextSeq `
  --input $ExportFile `
  --complete `
  --expected-count $RowCount `
  --batch-id $BatchId `
  --observed-at $ObsAt `
  --token-file "C:\ProgramData\RiskabilityExport\$SourceId.token"

if ($LASTEXITCODE -ne 0) { throw "riskability-send failed with exit code $LASTEXITCODE" }
Set-Content -Path "$SeqFile.tmp" -Value $NextSeq -NoNewline
Move-Item -Force "$SeqFile.tmp" $SeqFile
```

---

## Failure Recovery Runbook

### 1. Crash between KV Store commit and inbox archive

- **What happens**: Riskability committed sequence `N` to KV Store, then crashed before `acknowledge()` moved `N.ready.json` and its data file into `processed/`.
- **Behavior**: On the next scheduled run, Riskability reads `stats.sequence == N` and calls `read_next(source_id, N + 1)`. Any ready manifest with sequence `< N + 1` is ignored automatically, so ingestion continues with sequence `N + 1` without failing or re-applying `N`.
- **Operator cleanup**: Optional. Verify sequence `N` is committed in **Administration → Data sources**, then move the leftover `N.ready.json` and `N.<format>` into `<inbox_root>/<source_id>/processed/`.

### 2. Crash halfway through `acknowledge()`

- **What happens**: The data file was moved into `processed/`, then the process stopped before moving `N.ready.json`.
- **Behavior**: Retrying `acknowledge(source_id, batch)` detects that the data file is already in `processed/` and completes moving `N.ready.json`. Calling `acknowledge()` again after both files are archived is a no-op (`archived: false`).

### 3. Network timeout or dropped connection during `push`

- **What happens**: `riskability-send push` exited with code `1` due to a timeout or connection reset, and the producer does not know whether the server committed the batch.
- **Recovery**:
  1. **Do not increment `--sequence` and do not change `--batch-id`.**
  2. Retry the exact same `riskability-send push` command with the same `--sequence`, `--batch-id`, and payload.
  3. If the first attempt succeeded on the server, the retry returns `{"ok": true, ..., "duplicate": true}` (exit code `0`) and does not duplicate or overwrite data.
  4. If the first attempt never committed, the retry commits normally (`"duplicate": false`).

### 4. Sequence gap error (`Sequence gap in inbox ... expected N, found M`)

- **Cause**: Sequence `N` was never delivered (or was accidentally skipped by the producer) while sequence `M > N` is already staged.
- **Recovery**:
  1. Check the source's current committed sequence in **Administration → Data sources** (or `GET /services/riskability/sources`).
  2. Confirm whether batch `N` exists in upstream archives. If batch `N` was produced and dropped, place `N.ready.json` and its data file into the inbox; subsequent runs will process `N` then `M` in order.
  3. If batch `N` was lost before creation and sequence `M` is a **complete snapshot**, do not fabricate an empty delta to bridge the gap. Remove the unconsumed future manifest `M` from the inbox, re-stage the verified full snapshot as sequence `N` with a new `batch_id`, and reset the producer's local sequence file to `N`.

### 5. Integrity, completeness, or filesystem security errors

- **SHA-256 or `size_bytes` mismatch**: The payload file was modified or truncated after manifest creation. Re-export from the upstream system, remove the rejected manifest and data file from the inbox, and stage a fresh immutable batch for the expected sequence.
- **`expected_count` mismatch or missing `complete=true`**: The upstream export was truncated, paginated, or included an unexpected row count. Verify pagination finished upstream before re-running `riskability-send`. Never bypass `--complete` or edit `expected_count` to hide a partial export.
- **Symlink, hardlink, non-regular file, or world-writable directory rejected**: Inspect `$SPLUNK_HOME/var/lib/riskability/inbox/<source_id>/` with `ls -la`. Replace any symlinks or hardlinks with real regular files, and restore directory mode `0750` owned by the Splunk service user/group.

### 6. Credential and CA rotation

- **Source ingest token rotation**: Pause the producer, stage a new token securely, preview and apply the rotation on Data sources, then switch the producer token file and resume. Dry run checks local inputs. A successful delivery verifies both credentials.
- **Splunk CA rotation**: Append the new CA certificate to the PEM bundle referenced by `--ca-file` / `RISKABILITY_CA_FILE` before rotating the search-head TLS certificate, then remove the retired CA after cutover.
