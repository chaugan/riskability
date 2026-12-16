"""Secure monitored directory reader for file-delivered Riskability sources.

Reads immutable ``<sequence>.ready.json`` manifests and their same-directory
CSV, JSON, or NDJSON payload files from ``$SPLUNK_HOME/var/lib/riskability/inbox/<source_id>/``,
validating all integrity, completeness, and filesystem invariants before
returning a batch dict compatible with ``riskability.sources.changes()``.

Public API
----------
- ``inbox_root()`` -> ``str``
- ``ensure_inbox(source_id)`` -> ``str``
- ``read_next(source_id, sequence)`` -> ``Optional[Dict[str, Any]]``
- ``acknowledge(source_id, batch)`` -> ``Dict[str, Any]``
"""

from __future__ import annotations

import errno
import hashlib
import hmac
import json
import math
import os
import re
import stat
import time
from typing import Any, Dict, List, Mapping, Optional, Tuple

from . import source_adapters as adapters
from . import sources

# ---------------------------------------------------------------------------
# Public constants & limits
# ---------------------------------------------------------------------------

MAX_BYTES: int = sources.MAX_BYTES  # 16 MiB payload limit
MAX_RECORDS: int = sources.MAX_RECORDS  # 100,000 input rows limit
MAX_MANIFEST_BYTES: int = 64 * 1024  # 64 KiB manifest limit
MAX_DIR_ENTRIES: int = 10_000  # Bounded directory scan limit
MAX_SEQUENCE: int = 10**12
MAX_BATCH_ID_LEN: int = 160
MAX_FILENAME_LEN: int = 255
READ_CHUNK_BYTES: int = 64 * 1024

MANIFEST_SUFFIX: str = ".ready.json"
PROCESSED_DIRNAME: str = "processed"
DIR_MODE: int = 0o750

ALLOWED_MODES: Tuple[str, ...] = ("snapshot", "delta", "heartbeat")
ALLOWED_FORMATS: Tuple[str, ...] = ("csv", "json", "ndjson")
ALLOWED_MANIFEST_KEYS = frozenset(
    {
        "schema_version",
        "source_id",
        "sequence",
        "batch_id",
        "mode",
        "observed_at",
        "format",
        "file",
        "sha256",
        "size_bytes",
        "complete",
        "expected_count",
    }
)

_SOURCE_ID_RE = re.compile(r"^" + sources.SLUG + r"$")
_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,254}$")
_CANONICAL_SEQ_RE = re.compile(r"^[1-9][0-9]{0,12}$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")

_IS_POSIX: bool = os.name == "posix"
_SUPPORTS_DIR_FD: bool = (
    _IS_POSIX
    and os.open in os.supports_dir_fd
    and os.replace in os.supports_dir_fd
    and os.stat in os.supports_dir_fd
)
_O_NOFOLLOW: int = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY: int = getattr(os, "O_DIRECTORY", 0)
_O_NONBLOCK: int = getattr(os, "O_NONBLOCK", 0)


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------


def _validate_source_id(source_id: Any) -> str:
    if not isinstance(source_id, str):
        raise ValueError("Invalid source_id")
    if not _SOURCE_ID_RE.fullmatch(source_id):
        raise ValueError("Invalid source_id")
    if source_id.lower() == "native-swinv":
        raise ValueError("Reserved source name")
    return source_id


def _validate_sequence(sequence: Any, label: str = "Sequence") -> int:
    if isinstance(sequence, bool) or not isinstance(sequence, int):
        raise ValueError(f"{label} must be an integer between 1 and {MAX_SEQUENCE}")
    if sequence < 1 or sequence > MAX_SEQUENCE:
        raise ValueError(f"{label} must be between 1 and {MAX_SEQUENCE}")
    return sequence


def _validate_batch_id(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("Invalid batch_id")
    cleaned = value.strip()
    if (
        not cleaned
        or len(cleaned) > MAX_BATCH_ID_LEN
        or _CONTROL_CHARS_RE.search(cleaned)
    ):
        raise ValueError("Invalid batch_id")
    return cleaned


def _validate_filename(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("Invalid manifest file reference")
    if (
        not value
        or len(value) > MAX_FILENAME_LEN
        or "/" in value
        or "\\" in value
        or ":" in value
        or "\x00" in value
        or value in (".", "..")
        or value.startswith(".")
        or value.endswith(MANIFEST_SUFFIX)
        or not _SAFE_FILENAME_RE.fullmatch(value)
        or os.path.basename(value) != value
    ):
        raise ValueError("Invalid same-directory file reference in manifest")
    return value


def _validate_observed_at(value: Any, now: float) -> float:
    if isinstance(value, bool):
        raise ValueError("Invalid observed_at timestamp")
    if isinstance(value, (int, float)) and not math.isfinite(value):
        raise ValueError("Invalid observed_at timestamp")
    return sources.epoch(value, now)


def _loads_strict_json(raw_text: str) -> Any:
    """Parse JSON while rejecting duplicate keys and NaN/Infinity constants."""

    def _no_duplicate_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        obj: Dict[str, Any] = {}
        for key, val in pairs:
            if key in obj:
                raise ValueError(f"Duplicate JSON key in manifest: {key!r}")
            obj[key] = val
        return obj

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"Non-finite JSON constant in manifest: {token!r}")

    try:
        return json.loads(
            raw_text,
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed manifest JSON: {exc.msg}") from None


# ---------------------------------------------------------------------------
# Secure filesystem helpers
# ---------------------------------------------------------------------------


def _splunk_home() -> str:
    raw = os.environ.get("SPLUNK_HOME")
    if raw is None or raw == "":
        return "/opt/splunk"
    if "\x00" in raw or _CONTROL_CHARS_RE.search(raw):
        raise ValueError("Invalid SPLUNK_HOME environment variable")
    if not os.path.isabs(raw):
        raise ValueError("SPLUNK_HOME must be an absolute path")
    return os.path.normpath(raw)


def inbox_root() -> str:
    """Return the fixed monitored inbox root path: ``$SPLUNK_HOME/var/lib/riskability/inbox``."""
    return os.path.join(_splunk_home(), "var", "lib", "riskability", "inbox")


def _check_dir_stat(st: os.stat_result, label: str) -> None:
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"Symlink not permitted for {label}")
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"Expected a directory for {label}")
    if _IS_POSIX and (st.st_mode & stat.S_IWOTH):
        raise ValueError(f"Directory must not be world-writable: {label}")


def _verify_no_symlink_components(base: str, rel_parts: Tuple[str, ...]) -> None:
    """Verify every existing component under ``base`` in ``rel_parts`` is a safe directory."""
    cur = base
    for part in rel_parts:
        cur = os.path.join(cur, part)
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            return
        except OSError as exc:
            raise ValueError(f"Unable to inspect inbox directory: {exc.strerror}") from None
        _check_dir_stat(st, part)


def _mkdir_secure(path: str, label: str) -> None:
    try:
        os.mkdir(path, DIR_MODE)
        if _IS_POSIX:
            os.chmod(path, DIR_MODE)
    except FileExistsError:
        pass
    except OSError as exc:
        raise ValueError(f"Unable to create {label}: {exc.strerror}") from None
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ValueError(f"Unable to verify {label}: {exc.strerror}") from None
    _check_dir_stat(st, label)


def _open_dir_fd(path: str, label: str) -> Optional[int]:
    """Open a directory without following symlinks and verify its stat invariants."""
    if not _SUPPORTS_DIR_FD:
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise ValueError(f"Unable to inspect {label}: {exc.strerror}") from None
        _check_dir_stat(st, label)
        return None
    flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ValueError(f"Symlink or non-directory not permitted for {label}") from None
        raise ValueError(f"Unable to open {label}: {exc.strerror}") from None
    try:
        st = os.fstat(fd)
        _check_dir_stat(st, label)
    except Exception:
        os.close(fd)
        raise
    return fd


def _open_child_dir_fd(parent_fd: Optional[int], parent_path: str, name: str, label: str) -> Optional[int]:
    child_path = os.path.join(parent_path, name)
    if not _SUPPORTS_DIR_FD or parent_fd is None:
        try:
            st = os.lstat(child_path)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise ValueError(f"Unable to inspect {label}: {exc.strerror}") from None
        _check_dir_stat(st, label)
        return None
    flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW
    try:
        fd = os.open(name, flags, dir_fd=parent_fd)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ValueError(f"Symlink or non-directory not permitted for {label}") from None
        raise ValueError(f"Unable to open {label}: {exc.strerror}") from None
    try:
        st = os.fstat(fd)
        _check_dir_stat(st, label)
    except Exception:
        os.close(fd)
        raise
    return fd


def _check_regular_file_stat(st: os.stat_result, label: str) -> None:
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"Symlink not permitted for {label}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Only regular files are permitted in source inbox ({label})")
    if _IS_POSIX and st.st_nlink != 1:
        raise ValueError(f"Hardlinked files are not permitted in source inbox ({label})")


def _read_regular_file_bounded(
    dir_fd: Optional[int],
    dir_path: str,
    filename: str,
    max_bytes: int,
    label: str,
) -> Tuple[bytes, os.stat_result, str]:
    """Open a same-directory regular file without following symlinks and read bounded bytes."""
    full_path = os.path.join(dir_path, filename)
    if not _SUPPORTS_DIR_FD or dir_fd is None:
        try:
            lst = os.lstat(full_path)
        except FileNotFoundError:
            raise ValueError(f"Referenced {label} does not exist: {filename}") from None
        except OSError as exc:
            raise ValueError(f"Unable to stat {label}: {exc.strerror}") from None
        _check_regular_file_stat(lst, label)
        # Ensure resolved path stays strictly inside dir_path.
        expected_real = os.path.join(os.path.realpath(dir_path), filename)
        if os.path.realpath(full_path) != expected_real:
            raise ValueError(f"Path traversal or symlink detected for {label}")
        try:
            fd = os.open(full_path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
        except OSError as exc:
            raise ValueError(f"Unable to open {label}: {exc.strerror}") from None
    else:
        flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK
        try:
            fd = os.open(filename, flags, dir_fd=dir_fd)
        except FileNotFoundError:
            raise ValueError(f"Referenced {label} does not exist: {filename}") from None
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"Symlink not permitted for {label}") from None
            if exc.errno == errno.ENXIO:
                raise ValueError(f"Only regular files are permitted in source inbox ({label})") from None
            raise ValueError(f"Unable to open {label}: {exc.strerror}") from None

    try:
        st_before = os.fstat(fd)
        _check_regular_file_stat(st_before, label)
        if st_before.st_size > max_bytes:
            raise ValueError(f"{label} exceeds maximum size limit ({max_bytes} bytes)")

        hasher = hashlib.sha256()
        chunks: List[bytes] = []
        total = 0
        while True:
            remaining = max_bytes - total + 1
            to_read = min(READ_CHUNK_BYTES, remaining)
            chunk = os.read(fd, to_read)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{label} exceeds maximum size limit ({max_bytes} bytes)")
            hasher.update(chunk)
            chunks.append(chunk)

        st_after = os.fstat(fd)
        if (
            st_after.st_size != total
            or st_after.st_size != st_before.st_size
            or st_after.st_mtime_ns != st_before.st_mtime_ns
        ):
            raise ValueError(f"{label} changed while being read")

        return b"".join(chunks), st_before, hasher.hexdigest()
    finally:
        os.close(fd)


def _verify_file_for_archive(
    dir_fd: Optional[int], dir_path: str, filename: str, label: str
) -> bool:
    """Return True if ``filename`` exists as a safe regular file in ``dir_path``, False if absent."""
    full_path = os.path.join(dir_path, filename)
    try:
        if _SUPPORTS_DIR_FD and dir_fd is not None:
            st = os.stat(filename, dir_fd=dir_fd, follow_symlinks=False)
        else:
            st = os.lstat(full_path)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise ValueError(f"Unable to inspect {label}: {exc.strerror}") from None
    _check_regular_file_stat(st, label)
    return True


def _replace_into_processed(
    src_fd: Optional[int],
    src_dir: str,
    src_name: str,
    dst_fd: Optional[int],
    dst_dir: str,
    dst_name: str,
) -> str:
    dst_path = os.path.join(dst_dir, dst_name)
    try:
        if _SUPPORTS_DIR_FD and src_fd is not None and dst_fd is not None:
            os.replace(src_name, dst_name, src_dir_fd=src_fd, dst_dir_fd=dst_fd)
        else:
            os.replace(os.path.join(src_dir, src_name), dst_path)
    except OSError as exc:
        raise ValueError(f"Unable to archive inbox file {src_name}: {exc.strerror}") from None
    return dst_path


def _archived_data_name(sequence: int, data_filename: str) -> str:
    prefix = f"{sequence}."
    if data_filename.startswith(prefix):
        return data_filename
    candidate = f"{sequence}.{data_filename}"
    if len(candidate) <= MAX_FILENAME_LEN:
        return candidate
    return data_filename


def _list_inbox_entries(source_dir: str) -> List[str]:
    entries: List[str] = []
    try:
        with os.scandir(source_dir) as it:
            for entry in it:
                entries.append(entry.name)
                if len(entries) > MAX_DIR_ENTRIES:
                    raise ValueError(
                        f"Inbox directory exceeds entry limit ({MAX_DIR_ENTRIES})"
                    )
    except OSError as exc:
        raise ValueError(f"Unable to list inbox directory: {exc.strerror}") from None
    return entries


# ---------------------------------------------------------------------------
# Manifest parsing & validation
# ---------------------------------------------------------------------------


def _parse_and_validate_manifest(
    raw_bytes: bytes, source_id: str, expected_sequence: int, now: float
) -> Dict[str, Any]:
    if not raw_bytes:
        raise ValueError("Ready manifest is empty")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("Ready manifest must be valid UTF-8") from None
    if "\x00" in text:
        raise ValueError("Ready manifest contains NUL bytes")

    doc = _loads_strict_json(text)
    if not isinstance(doc, dict):
        raise ValueError("Ready manifest must be a JSON object")

    unknown = sorted(set(doc.keys()) - ALLOWED_MANIFEST_KEYS)
    if unknown:
        raise ValueError(f"Unexpected manifest fields: {', '.join(unknown)}")

    if "schema_version" in doc:
        sv = doc["schema_version"]
        if isinstance(sv, bool) or sv != 1:
            raise ValueError("Unsupported manifest schema_version")

    if "source_id" in doc:
        if _validate_source_id(doc["source_id"]) != source_id:
            raise ValueError("Manifest source_id does not match inbox directory")

    seq = _validate_sequence(doc.get("sequence"), "Manifest sequence")
    if seq != expected_sequence:
        raise ValueError(
            f"Manifest sequence {seq} does not match filename sequence {expected_sequence}"
        )

    batch_id = _validate_batch_id(doc.get("batch_id"))
    mode = doc.get("mode")
    if mode not in ALLOWED_MODES:
        raise ValueError("Invalid batch mode in manifest")

    observed_at = _validate_observed_at(doc.get("observed_at"), now)

    out: Dict[str, Any] = {
        "sequence": seq,
        "batch_id": batch_id,
        "mode": mode,
        "observed_at": observed_at,
    }

    if "complete" in doc:
        if not isinstance(doc["complete"], bool):
            raise ValueError("Manifest complete field must be a boolean")
        if doc["complete"] is not True:
            raise ValueError("Incomplete batch manifest cannot be ingested")

    if mode == "heartbeat":
        for forbidden in ("file", "format", "sha256", "size_bytes", "expected_count"):
            if forbidden in doc and doc[forbidden] not in (None, ""):
                raise ValueError(f"Heartbeat manifest must not include {forbidden}")
        return out

    # Snapshot or delta mode requires a same-directory file, format, and sha256.
    filename = _validate_filename(doc.get("file"))
    fmt = doc.get("format")
    if not isinstance(fmt, str) or fmt not in ALLOWED_FORMATS:
        raise ValueError("Manifest format must be one of csv, json, ndjson")

    sha = doc.get("sha256")
    if not isinstance(sha, str) or not _SHA256_RE.fullmatch(sha):
        raise ValueError("Manifest sha256 must be a 64-character hex digest")

    out["file"] = filename
    out["format"] = fmt
    out["sha256"] = sha.lower()

    if "size_bytes" in doc and doc["size_bytes"] is not None:
        sz = doc["size_bytes"]
        if isinstance(sz, bool) or not isinstance(sz, int) or sz <= 0 or sz > MAX_BYTES:
            raise ValueError(
                f"Manifest size_bytes must be an integer between 1 and {MAX_BYTES}"
            )
        out["size_bytes"] = sz

    if mode == "snapshot":
        if doc.get("complete") is not True:
            raise ValueError("Snapshot manifest requires complete=true")
        exp = doc.get("expected_count")
        if isinstance(exp, bool) or not isinstance(exp, int) or exp < 0 or exp > MAX_RECORDS:
            raise ValueError(
                f"Snapshot manifest requires integer expected_count between 0 and {MAX_RECORDS}"
            )
        out["complete"] = True
        out["expected_count"] = exp
    else:
        if doc.get("complete") is True:
            out["complete"] = True
        if "expected_count" in doc and doc["expected_count"] is not None:
            exp = doc["expected_count"]
            if (
                isinstance(exp, bool)
                or not isinstance(exp, int)
                or exp < 0
                or exp > MAX_RECORDS
            ):
                raise ValueError(
                    f"Manifest expected_count must be an integer between 0 and {MAX_RECORDS}"
                )
            out["expected_count"] = exp

    return out


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def ensure_inbox(source_id: str) -> str:
    """Securely create and verify ``<inbox_root>/<source_id>/`` and its archive directory."""
    sid = _validate_source_id(source_id)
    base = _splunk_home()
    rel_root = ("var", "lib", "riskability", "inbox")
    _verify_no_symlink_components(base, rel_root)

    cur = base
    for part in rel_root:
        cur = os.path.join(cur, part)
        if not os.path.lexists(cur):
            _mkdir_secure(cur, part)
        else:
            st = os.lstat(cur)
            _check_dir_stat(st, part)

    root = inbox_root()
    source_dir = os.path.join(root, sid)
    _mkdir_secure(source_dir, sid)

    # Confirm realpath containment before creating processed subdirectory.
    if os.path.realpath(source_dir) != os.path.join(os.path.realpath(root), sid):
        raise ValueError("Symlink or path escape detected in source inbox")

    processed_dir = os.path.join(source_dir, PROCESSED_DIRNAME)
    _mkdir_secure(processed_dir, PROCESSED_DIRNAME)

    if os.path.realpath(processed_dir) != os.path.join(
        os.path.realpath(source_dir), PROCESSED_DIRNAME
    ):
        raise ValueError("Symlink or path escape detected in processed archive directory")

    return source_dir


def read_next(source_id: str, sequence: int, *, require_directory: bool = False) -> Optional[Dict[str, Any]]:
    """Read and validate the ready batch for exactly ``sequence``, or return ``None``.

    Ignores ready manifests with sequence numbers lower than ``sequence`` so a
    crash between KV Store commit and ``acknowledge()`` is tolerated safely.
    Raises ``ValueError`` on sequence gaps, integrity failures, completeness
    mismatches, or filesystem security violations.
    """
    sid = _validate_source_id(source_id)
    expected_seq = _validate_sequence(sequence, "Sequence")
    base = _splunk_home()
    rel_root = ("var", "lib", "riskability", "inbox")
    _verify_no_symlink_components(base, rel_root)

    root = inbox_root()
    root_fd = _open_dir_fd(root, "inbox")
    if root_fd is None and not os.path.lexists(root):
        if require_directory:
            raise ValueError("Inbox root unavailable on this search head. Check the shared mount.")
        return None

    source_dir = os.path.join(root, sid)
    source_fd: Optional[int] = None
    try:
        source_fd = _open_child_dir_fd(root_fd, root, sid, sid)
        if source_fd is None and not os.path.lexists(source_dir):
            if require_directory:
                raise ValueError("Source inbox unavailable on this search head. Check the shared mount.")
            return None
        if os.path.realpath(source_dir) != os.path.join(os.path.realpath(root), sid):
            raise ValueError("Symlink or path escape detected in source inbox")

        entries = _list_inbox_entries(source_dir)
        ready_sequences: List[int] = []
        for name in entries:
            if name.startswith(".") or not name.endswith(MANIFEST_SUFFIX):
                continue
            prefix = name[: -len(MANIFEST_SUFFIX)]
            if not _CANONICAL_SEQ_RE.fullmatch(prefix):
                raise ValueError(f"Invalid ready manifest filename: {name}")
            seq_num = int(prefix)
            if seq_num > MAX_SEQUENCE:
                raise ValueError(f"Ready manifest sequence out of range: {name}")
            ready_sequences.append(seq_num)

        # Ignore old sequences (< expected_seq) left behind by a crash between commit and archive.
        pending = sorted(s for s in ready_sequences if s >= expected_seq)
        if not pending:
            return None
        if pending[0] > expected_seq:
            raise ValueError(
                f"Sequence gap in inbox for {sid}: expected {expected_seq}, found {pending[0]}"
            )

        manifest_name = f"{expected_seq}{MANIFEST_SUFFIX}"
        manifest_bytes, manifest_stat, _ = _read_regular_file_bounded(
            source_fd, source_dir, manifest_name, MAX_MANIFEST_BYTES, "manifest"
        )
        now = time.time()
        manifest = _parse_and_validate_manifest(
            manifest_bytes, sid, expected_seq, now
        )

        if manifest["mode"] == "heartbeat":
            return {
                "mode": "heartbeat",
                "sequence": manifest["sequence"],
                "batch_id": manifest["batch_id"],
                "observed_at": manifest["observed_at"],
                "data": "",
            }

        data_name = manifest["file"]
        data_bytes, data_stat, actual_sha256 = _read_regular_file_bounded(
            source_fd, source_dir, data_name, MAX_BYTES, "data file"
        )
        if (data_stat.st_dev, data_stat.st_ino) == (
            manifest_stat.st_dev,
            manifest_stat.st_ino,
        ):
            raise ValueError("Manifest cannot reference itself as the data file")

        if not data_bytes:
            raise ValueError("Referenced data file is empty")

        if "size_bytes" in manifest and len(data_bytes) != manifest["size_bytes"]:
            raise ValueError("Data file size does not match manifest size_bytes")

        if not hmac.compare_digest(actual_sha256, manifest["sha256"]):
            raise ValueError("Data file SHA-256 digest does not match manifest")

        try:
            data_text = data_bytes.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("Data file must be valid UTF-8") from None
        if "\x00" in data_text:
            raise ValueError("Data file contains NUL bytes")

        rows = adapters.parse_payload(data_text, manifest["format"])
        if len(rows) > MAX_RECORDS:
            raise ValueError(
                f"Input row count ({len(rows)}) exceeds limit ({MAX_RECORDS})"
            )

        if "expected_count" in manifest and len(rows) != manifest["expected_count"]:
            raise ValueError(
                f"Parsed row count ({len(rows)}) does not match expected_count ({manifest['expected_count']})"
            )

        batch: Dict[str, Any] = {
            "mode": manifest["mode"],
            "sequence": manifest["sequence"],
            "batch_id": manifest["batch_id"],
            "observed_at": manifest["observed_at"],
            "format": manifest["format"],
            "data": data_text,
        }
        if manifest["mode"] == "snapshot":
            batch["complete"] = True
            batch["expected_count"] = manifest["expected_count"]
        else:
            if manifest.get("complete") is True:
                batch["complete"] = True
            if "expected_count" in manifest:
                batch["expected_count"] = manifest["expected_count"]

        return batch
    finally:
        if source_fd is not None:
            os.close(source_fd)
        if root_fd is not None:
            os.close(root_fd)


def acknowledge(source_id: str, batch: Mapping[str, Any]) -> Dict[str, Any]:
    """Archive a committed batch's manifest and data file into ``processed/``.

    Safe to retry if a crash occurred between KV Store commit and archiving, or
    mid-archive between moving the data file and moving the manifest.
    """
    sid = _validate_source_id(source_id)
    if not isinstance(batch, Mapping):
        raise ValueError("Provide a batch dict to acknowledge")
    seq = _validate_sequence(batch.get("sequence"), "Batch sequence")
    batch_id = _validate_batch_id(batch.get("batch_id"))

    base = _splunk_home()
    rel_root = ("var", "lib", "riskability", "inbox")
    _verify_no_symlink_components(base, rel_root)

    root = inbox_root()
    source_dir = os.path.join(root, sid)
    processed_dir = os.path.join(source_dir, PROCESSED_DIRNAME)

    root_fd = _open_dir_fd(root, "inbox")
    if root_fd is None and not os.path.lexists(root):
        raise ValueError("Source inbox root does not exist")

    source_fd: Optional[int] = None
    processed_fd: Optional[int] = None
    try:
        source_fd = _open_child_dir_fd(root_fd, root, sid, sid)
        if source_fd is None and not os.path.lexists(source_dir):
            raise ValueError(f"Source inbox directory does not exist for {sid}")
        if os.path.realpath(source_dir) != os.path.join(os.path.realpath(root), sid):
            raise ValueError("Symlink or path escape detected in source inbox")

        manifest_name = f"{seq}{MANIFEST_SUFFIX}"
        manifest_present = _verify_file_for_archive(
            source_fd, source_dir, manifest_name, "manifest"
        )

        # Ensure processed/ exists securely.
        if not os.path.lexists(processed_dir):
            _mkdir_secure(processed_dir, PROCESSED_DIRNAME)
        processed_fd = _open_child_dir_fd(
            source_fd, source_dir, PROCESSED_DIRNAME, PROCESSED_DIRNAME
        )
        if os.path.realpath(processed_dir) != os.path.join(
            os.path.realpath(source_dir), PROCESSED_DIRNAME
        ):
            raise ValueError("Symlink or path escape detected in processed archive directory")

        archived_manifest_path = os.path.join(processed_dir, manifest_name)
        if not manifest_present:
            # Already archived (or absent after prior ack) — tolerate idempotent retry.
            return {
                "archived": False,
                "sequence": seq,
                "manifest": archived_manifest_path
                if os.path.lexists(archived_manifest_path)
                else None,
                "data": None,
            }

        manifest_bytes, _, _ = _read_regular_file_bounded(
            source_fd, source_dir, manifest_name, MAX_MANIFEST_BYTES, "manifest"
        )
        manifest = _parse_and_validate_manifest(
            manifest_bytes, sid, seq, time.time()
        )
        if manifest["batch_id"] != batch_id:
            raise ValueError("Inbox manifest batch_id does not match acknowledged batch")

        archived_data_path: Optional[str] = None
        if manifest["mode"] != "heartbeat":
            data_name = manifest["file"]
            dst_data_name = _archived_data_name(seq, data_name)
            if _verify_file_for_archive(source_fd, source_dir, data_name, "data file"):
                archived_data_path = _replace_into_processed(
                    source_fd,
                    source_dir,
                    data_name,
                    processed_fd,
                    processed_dir,
                    dst_data_name,
                )
            else:
                # Tolerate crash after moving data file and before moving manifest.
                candidate = os.path.join(processed_dir, dst_data_name)
                if os.path.lexists(candidate):
                    archived_data_path = candidate

        archived_manifest_path = _replace_into_processed(
            source_fd,
            source_dir,
            manifest_name,
            processed_fd,
            processed_dir,
            manifest_name,
        )
        return {
            "archived": True,
            "sequence": seq,
            "manifest": archived_manifest_path,
            "data": archived_data_path,
        }
    finally:
        if processed_fd is not None:
            os.close(processed_fd)
        if source_fd is not None:
            os.close(source_fd)
        if root_fd is not None:
            os.close(root_fd)
