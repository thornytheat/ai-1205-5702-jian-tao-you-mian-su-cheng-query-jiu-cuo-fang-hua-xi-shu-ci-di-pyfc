"""SQLite WAL connection manager, atomic JSON I/O, and read-only runtime resolution."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class CeramicRuntimePaths:
    """Resolved read-only source root and writable runtime workspace paths."""

    project_root: Path
    runtime_dir: Path
    db_path: Path
    exports_dir: Path


def resolve_project_root() -> Path:
    """Locate repository root containing configs/ and sample_data/ without assuming cwd."""
    here = Path(__file__).resolve()
    for candidate in (here.parents[3], here.parents[2], Path.cwd()):
        if (candidate / "configs").is_dir() or (candidate / "sample_data").is_dir():
            return candidate
    return here.parents[3]


def resolve_runtime_dir(explicit_dir: str | Path | None = None) -> Path:
    """Resolve a guaranteed-writable runtime directory, honoring TMPDIR for /work:ro."""
    if explicit_dir is not None:
        target = Path(explicit_dir)
    elif os.environ.get("CERAMIC_TILE_RUNTIME_DIR"):
        target = Path(os.environ["CERAMIC_TILE_RUNTIME_DIR"])
    else:
        base_tmp = Path(os.environ.get("TMPDIR") or tempfile.gettempdir())
        target = base_tmp / "ceramic_tile_query_runtime"
    target.mkdir(parents=True, exist_ok=True)
    return target


def build_runtime_paths(explicit_dir: str | Path | None = None) -> CeramicRuntimePaths:
    """Construct project and writable runtime paths."""
    project_root = resolve_project_root()
    runtime_dir = resolve_runtime_dir(explicit_dir)
    exports_dir = runtime_dir / "exports"
    exports_dir.mkdir(parents=True, exist_ok=True)
    return CeramicRuntimePaths(
        project_root=project_root,
        runtime_dir=runtime_dir,
        db_path=runtime_dir / "ceramic_lexicon.sqlite3",
        exports_dir=exports_dir,
    )


def compute_config_hash(payload: Any) -> str:
    """Compute a deterministic SHA-256 fingerprint for lexicon/policy/calibration dicts."""
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


RULE_FINGERPRINT_SCHEMA = "ceramic-rule-content-v1"


def _canonical_rule_sections(alias_rules: Any, wetzone_policies: Any) -> dict[str, Any]:
    """Normalize rule sections (dicts or contract dataclasses) for content fingerprinting."""

    def _canon(items: Any) -> list[Any]:
        normalized: list[Any] = []
        for item in items or []:
            if hasattr(item, "to_dict") and callable(item.to_dict):
                normalized.append(item.to_dict())
            else:
                normalized.append(item)
        return normalized

    return {
        "alias_rules": _canon(alias_rules),
        "wetzone_policies": _canon(wetzone_policies),
    }


def compute_rule_fingerprint(alias_rules: Any, wetzone_policies: Any | None = None) -> str:
    """Fingerprint only the rule-bearing content (alias rewrite rules + wet-zone policies).

    Unlike :func:`compute_config_hash`, this excludes rollout traffic parameters
    (``canary_pct`` / ``version`` / ``status``), so a pure traffic-percentage
    adjustment leaves the retrieval-correction and wet-zone rule results reusable.
    """
    material = _canonical_rule_sections(alias_rules, wetzone_policies)
    encoded = json.dumps(material, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(f"{RULE_FINGERPRINT_SCHEMA}|".encode("utf-8") + encoded).hexdigest()


def compute_edition_rule_fingerprint(edition_payload: dict[str, Any]) -> str:
    """Compute the stable rule-content fingerprint of a versioned edition payload."""
    return compute_rule_fingerprint(
        edition_payload.get("alias_rules", []),
        edition_payload.get("wetzone_policies", []),
    )


def atomic_write_json(target_path: str | Path, payload: Any) -> Path:
    """Write JSON atomically via same-directory tempfile + fsync + os.replace."""
    target = Path(target_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".ceramic_", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, target)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise
    return target


def read_json_file(path: str | Path) -> Any:
    """Read UTF-8 (with optional BOM) JSON file safely."""
    raw = Path(path).read_text(encoding="utf-8-sig")
    return json.loads(raw)


def load_defaults_config(config_path: str | Path | None = None) -> dict[str, Any]:
    """Load default lexicon/calibration config from CERAMIC_TILE_CONFIG or configs/."""
    if config_path is not None:
        resolved = Path(config_path)
    elif os.environ.get("CERAMIC_TILE_CONFIG"):
        resolved = Path(os.environ["CERAMIC_TILE_CONFIG"])
    else:
        resolved = resolve_project_root() / "configs" / "ceramic_lexicon_defaults.json"
    if resolved.is_file():
        return read_json_file(resolved)
    return {
        "schema_version": "1.0.0",
        "default_edition_id": "ed-2026-12-canary",
        "beam_search": {"beam_width": 5, "length_alpha": 0.65, "max_ngram_repeat": 1, "max_steps": 8},
        "calibration": {
            "temperature": 1.48,
            "ood_energy_threshold": -1.35,
            "max_z_distance": 4.25,
            "min_confidence_floor": 0.28,
        },
        "rollout": {"baseline_edition": "ed-2026-11-stable", "canary_edition": "ed-2026-12-canary", "canary_pct": 25},
    }


class CeramicWalStore:
    """Thread-safe SQLite WAL store for lexicon rollout editions and hash-chained audit vault."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_schema(self) -> None:
        conn = self.connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS lexicon_editions (
                    edition_id TEXT PRIMARY KEY,
                    version INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    canary_pct INTEGER NOT NULL,
                    config_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS rollout_pointer (
                    slot_id TEXT PRIMARY KEY,
                    baseline_edition TEXT NOT NULL,
                    canary_edition TEXT NOT NULL,
                    canary_pct INTEGER NOT NULL,
                    active_config_hash TEXT NOT NULL,
                    pointer_version INTEGER NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS vault_ledger (
                    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    entry_id TEXT UNIQUE NOT NULL,
                    event_type TEXT NOT NULL,
                    edition_id TEXT NOT NULL,
                    config_hash TEXT NOT NULL,
                    query_id TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS rule_fences (
                    fence_seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    fence_id TEXT UNIQUE NOT NULL,
                    kind TEXT NOT NULL DEFAULT 'ROLLBACK_BARRIER',
                    action TEXT NOT NULL,
                    target_edition_id TEXT NOT NULL,
                    withdrawn_edition_id TEXT,
                    target_config_hash TEXT NOT NULL DEFAULT '',
                    withdrawn_config_hash TEXT,
                    pointer_version_before INTEGER,
                    pointer_version_after INTEGER,
                    audit_entry_id TEXT,
                    audit_seq_id INTEGER,
                    reason TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS computed_receipts (
                    receipt_seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    receipt_id TEXT UNIQUE NOT NULL,
                    query_id TEXT NOT NULL,
                    routing_key TEXT NOT NULL DEFAULT '',
                    foreman_id TEXT NOT NULL DEFAULT '',
                    edition_id TEXT NOT NULL,
                    edition_version INTEGER,
                    config_hash TEXT NOT NULL,
                    rule_fingerprint TEXT NOT NULL DEFAULT '',
                    applied_policy_id TEXT,
                    ban_order_id TEXT,
                    verdict TEXT NOT NULL DEFAULT '',
                    pinned_pointer_version INTEGER,
                    pin_bucket INTEGER,
                    raw_query TEXT NOT NULL DEFAULT '',
                    candidate_spec_json TEXT NOT NULL DEFAULT '{}',
                    result_payload_json TEXT NOT NULL DEFAULT '{}',
                    status TEXT NOT NULL,
                    adjudication_json TEXT,
                    fence_id TEXT,
                    audit_entry_id TEXT,
                    audit_seq_id INTEGER,
                    computed_at TEXT NOT NULL,
                    adjudicated_at TEXT
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS lexicon_edition_versions (
                    edition_id TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    config_hash TEXT NOT NULL,
                    rule_fingerprint TEXT NOT NULL DEFAULT '',
                    payload_json TEXT NOT NULL,
                    change_reason TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (edition_id, version)
                );
                """
            )
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()
