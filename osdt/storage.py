"""SQLite longitudinal store: immutable event occurrences, durable incidents, error-code cache, and human feedback."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import sqlite3
from pathlib import Path
from typing import Any, Iterator


class StateStore:
    """Stores immutable event occurrences, scan history, durable incidents, and separate user feedback."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path.resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        con = sqlite3.connect(str(self.db_path), timeout=10.0)
        con.row_factory = sqlite3.Row
        try:
            with con:
                yield con
        finally:
            con.close()

    def _init_schema(self) -> None:
        with self._connect() as con:
            con.executescript(
                """
                CREATE TABLE IF NOT EXISTS runs (
                    run_id TEXT PRIMARY KEY,
                    collected_at TEXT NOT NULL,
                    os_family TEXT NOT NULL,
                    lookback_days INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    llm_invoked INTEGER NOT NULL,
                    bundle_count INTEGER NOT NULL,
                    report_path TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS event_occurrences (
                    evidence_id TEXT PRIMARY KEY,
                    signature_id TEXT NOT NULL,
                    incident_id TEXT NOT NULL,
                    source TEXT NOT NULL,
                    component TEXT NOT NULL,
                    occurred_at TEXT NOT NULL,
                    first_observed_at TEXT NOT NULL,
                    last_observed_at TEXT NOT NULL,
                    first_run_id TEXT NOT NULL,
                    last_run_id TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS seen_signatures (
                    signature_id TEXT PRIMARY KEY,
                    component TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    first_observed_at TEXT NOT NULL DEFAULT '',
                    last_observed_at TEXT NOT NULL DEFAULT '',
                    last_count INTEGER NOT NULL,
                    total_runs_seen INTEGER NOT NULL DEFAULT 1,
                    algo_version TEXT NOT NULL DEFAULT '1.0.0',
                    canonical_anchor_key TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS signature_equivalences (
                    signature_id TEXT PRIMARY KEY,
                    canonical_anchor_key TEXT NOT NULL,
                    incident_id TEXT NOT NULL,
                    algo_version TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS incident_feedback (
                    incident_id TEXT PRIMARY KEY,
                    disposition TEXT NOT NULL,
                    note TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS watermarks (
                    channel TEXT PRIMARY KEY,
                    last_record_id INTEGER,
                    last_timestamp TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS error_code_cache (
                    code TEXT PRIMARY KEY,
                    meaning TEXT NOT NULL,
                    plain_english TEXT NOT NULL,
                    doc_url TEXT NOT NULL,
                    source TEXT NOT NULL,
                    cached_at TEXT NOT NULL
                );
                """
            )
            # Backwards-compatible migration for existing DBs created before first_observed_at existed
            cols = {row["name"] for row in con.execute("PRAGMA table_info(seen_signatures)").fetchall()}
            if "first_observed_at" not in cols:
                con.execute("ALTER TABLE seen_signatures ADD COLUMN first_observed_at TEXT NOT NULL DEFAULT ''")
            if "last_observed_at" not in cols:
                con.execute("ALTER TABLE seen_signatures ADD COLUMN last_observed_at TEXT NOT NULL DEFAULT ''")
            if "algo_version" not in cols:
                con.execute("ALTER TABLE seen_signatures ADD COLUMN algo_version TEXT NOT NULL DEFAULT '1.0.0'")
            if "canonical_anchor_key" not in cols:
                con.execute("ALTER TABLE seen_signatures ADD COLUMN canonical_anchor_key TEXT NOT NULL DEFAULT ''")

    def get_seen_signatures(self) -> dict[str, dict[str, Any]]:
        with self._connect() as con:
            rows = con.execute(
                "SELECT signature_id, component, first_seen, last_seen, first_observed_at, "
                "last_observed_at, last_count, total_runs_seen, algo_version, canonical_anchor_key "
                "FROM seen_signatures"
            ).fetchall()
            return {r["signature_id"]: dict(r) for r in rows}

    def get_signature_equivalences(self) -> dict[str, list[dict[str, Any]]]:
        """Return signature migration/equivalence mappings indexed by canonical_anchor_key."""
        with self._connect() as con:
            rows = con.execute(
                "SELECT signature_id, canonical_anchor_key, incident_id, algo_version, created_at "
                "FROM signature_equivalences"
            ).fetchall()
            out: dict[str, list[dict[str, Any]]] = {}
            for r in rows:
                out.setdefault(str(r["canonical_anchor_key"]), []).append(dict(r))
            return out

    def get_known_occurrences(self) -> dict[str, dict[str, Any]]:
        with self._connect() as con:
            rows = con.execute(
                "SELECT evidence_id, signature_id, incident_id, occurred_at, first_observed_at, "
                "last_observed_at, first_run_id, last_run_id FROM event_occurrences"
            ).fetchall()
            return {r["evidence_id"]: dict(r) for r in rows}

    def get_last_run_timestamp(self, exclude_run_id: str | None = None) -> str | None:
        with self._connect() as con:
            if exclude_run_id:
                row = con.execute(
                    "SELECT collected_at FROM runs WHERE run_id != ? ORDER BY collected_at DESC LIMIT 1",
                    (exclude_run_id,),
                ).fetchone()
            else:
                row = con.execute(
                    "SELECT collected_at FROM runs ORDER BY collected_at DESC LIMIT 1"
                ).fetchone()
            return str(row["collected_at"]) if row else None

    def get_all_feedback(self) -> dict[str, dict[str, Any]]:
        with self._connect() as con:
            rows = con.execute(
                "SELECT incident_id, disposition, note, updated_at FROM incident_feedback"
            ).fetchall()
            return {r["incident_id"]: dict(r) for r in rows}

    def set_feedback(self, incident_id: str, disposition: str, note: str = "") -> dict[str, Any]:
        allowed = {"confirmed", "false_positive", "expected_behavior", "unresolved", "resolved"}
        disp = disposition.strip().lower()
        if disp not in allowed:
            raise ValueError(f"Invalid disposition '{disposition}'. Must be one of: {sorted(allowed)}")
        now = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        with self._connect() as con:
            con.execute(
                """
                INSERT OR REPLACE INTO incident_feedback (incident_id, disposition, note, updated_at)
                VALUES (?, ?, ?, ?)
                """,
                (incident_id.strip(), disp, note.strip()[:500], now),
            )
        return {"incident_id": incident_id.strip(), "disposition": disp, "note": note.strip()[:500], "updated_at": now}

    def get_cached_error_code(self, code: str) -> dict[str, Any] | None:
        with self._connect() as con:
            row = con.execute(
                "SELECT code, meaning, plain_english, doc_url, source FROM error_code_cache WHERE code = ?",
                (code,),
            ).fetchone()
            return dict(row) if row else None

    def cache_error_code(
        self, code: str, meaning: str, plain_english: str, doc_url: str, source: str
    ) -> None:
        now = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        with self._connect() as con:
            con.execute(
                """
                INSERT OR REPLACE INTO error_code_cache
                    (code, meaning, plain_english, doc_url, source, cached_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (code, meaning, plain_english, doc_url, source, now),
            )

    def record_run(
        self,
        run_id: str,
        collected_at: str,
        os_family: str,
        lookback_days: int,
        status: str,
        llm_invoked: bool,
        bundle_count: int,
        report_path: str,
        signatures: list[dict[str, Any]],
        occurrences: list[dict[str, Any]] | None = None,
    ) -> None:
        with self._connect() as con:
            con.execute(
                """
                INSERT OR REPLACE INTO runs
                    (run_id, collected_at, os_family, lookback_days, status, llm_invoked, bundle_count, report_path)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    collected_at,
                    os_family,
                    int(lookback_days),
                    status,
                    1 if llm_invoked else 0,
                    int(bundle_count),
                    report_path,
                ),
            )

            # Store immutable event occurrences independently of how many scans observe them
            for occ in occurrences or []:
                ev_id = str(occ.get("evidence_id", ""))
                if not ev_id:
                    continue
                existing_occ = con.execute(
                    "SELECT evidence_id FROM event_occurrences WHERE evidence_id = ?",
                    (ev_id,),
                ).fetchone()
                if existing_occ:
                    con.execute(
                        "UPDATE event_occurrences SET last_observed_at = ?, last_run_id = ? WHERE evidence_id = ?",
                        (collected_at, run_id, ev_id),
                    )
                else:
                    con.execute(
                        """
                        INSERT INTO event_occurrences
                            (evidence_id, signature_id, incident_id, source, component, occurred_at,
                             first_observed_at, last_observed_at, first_run_id, last_run_id)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            ev_id,
                            str(occ.get("signature_id", "")),
                            str(occ.get("incident_id", "")),
                            str(occ.get("source", "")),
                            str(occ.get("component", "")),
                            str(occ.get("occurred_at", collected_at)),
                            collected_at,
                            collected_at,
                            run_id,
                            run_id,
                        ),
                    )

            for sig in signatures:
                sig_id = str(sig.get("signature_id", ""))
                if not sig_id:
                    continue
                algo_ver = str(sig.get("signature_algo_version", "2.0.0"))
                anchor_key = str(sig.get("canonical_anchor_key", ""))
                inc_id = str(sig.get("incident_id", ""))
                existing = con.execute(
                    "SELECT total_runs_seen, first_seen, first_observed_at FROM seen_signatures WHERE signature_id = ?",
                    (sig_id,),
                ).fetchone()
                if existing:
                    con.execute(
                        """
                        UPDATE seen_signatures
                        SET last_seen = ?, last_observed_at = ?, last_count = ?, total_runs_seen = ?,
                            algo_version = ?, canonical_anchor_key = ?
                        WHERE signature_id = ?
                        """,
                        (
                            str(sig.get("last_seen", collected_at)),
                            collected_at,
                            int(sig.get("count", 0)),
                            int(existing["total_runs_seen"]) + 1,
                            algo_ver,
                            anchor_key,
                            sig_id,
                        ),
                    )
                else:
                    con.execute(
                        """
                        INSERT INTO seen_signatures
                            (signature_id, component, first_seen, last_seen, first_observed_at, last_observed_at,
                             last_count, total_runs_seen, algo_version, canonical_anchor_key)
                        VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                        """,
                        (
                            sig_id,
                            str(sig.get("component", "unknown")),
                            str(sig.get("first_seen", collected_at)),
                            str(sig.get("last_seen", collected_at)),
                            str(sig.get("first_observed_at") or collected_at),
                            collected_at,
                            int(sig.get("count", 0)),
                            algo_ver,
                            anchor_key,
                        ),
                    )
                if anchor_key:
                    con.execute(
                        """
                        INSERT OR REPLACE INTO signature_equivalences
                            (signature_id, canonical_anchor_key, incident_id, algo_version, created_at)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (sig_id, anchor_key, inc_id, algo_ver, collected_at),
                    )
