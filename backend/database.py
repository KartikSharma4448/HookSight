"""SQLite persistence layer for HookSight."""
from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

DB_PATH = os.getenv("HOOKSIGHT_DB_PATH", os.path.join(os.path.dirname(__file__), "hooksight.db"))


@contextmanager
def get_conn(db_path: Optional[str] = None):
    path = db_path or DB_PATH
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db(db_path: Optional[str] = None) -> None:
    with get_conn(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                registrable_domain TEXT NOT NULL,
                score INTEGER NOT NULL,
                verdict TEXT NOT NULL,
                deep_scan INTEGER NOT NULL DEFAULT 1,
                flagged_count INTEGER NOT NULL DEFAULT 0,
                result_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS reported_urls (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                notes TEXT DEFAULT '',
                verdict TEXT DEFAULT 'REPORTED',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS quiz_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                score INTEGER NOT NULL,
                total INTEGER NOT NULL,
                best_streak INTEGER NOT NULL,
                accuracy INTEGER NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS blocklist_cache (
                url TEXT PRIMARY KEY,
                source TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """
        )


def save_scan(result: Dict[str, Any], deep_scan: bool = True, db_path: Optional[str] = None) -> int:
    now = datetime.now(timezone.utc).isoformat()
    with get_conn(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO scans (url, registrable_domain, score, verdict, deep_scan, flagged_count, result_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                result["raw"],
                result["hostParts"]["registrable"],
                int(result["score"]),
                result["verdict"],
                1 if deep_scan else 0,
                len(result.get("flaggedRules", [])),
                json.dumps(result),
                now,
            ),
        )
        return int(cur.lastrowid)


def list_scans(limit: int = 25, db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    with get_conn(db_path) as conn:
        rows = conn.execute(
            "SELECT id, url, registrable_domain, score, verdict, deep_scan, flagged_count, created_at FROM scans ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]


def clear_scans(db_path: Optional[str] = None) -> None:
    with get_conn(db_path) as conn:
        conn.execute("DELETE FROM scans")


def save_report(url: str, notes: str = "", db_path: Optional[str] = None) -> int:
    now = datetime.now(timezone.utc).isoformat()
    with get_conn(db_path) as conn:
        cur = conn.execute(
            "INSERT INTO reported_urls (url, notes, created_at) VALUES (?, ?, ?)",
            (url.strip(), notes.strip(), now),
        )
        return int(cur.lastrowid)


def list_reports(limit: int = 50, db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    with get_conn(db_path) as conn:
        rows = conn.execute(
            "SELECT id, url, notes, verdict, created_at FROM reported_urls ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]


def save_quiz_attempt(score: int, total: int, best_streak: int, db_path: Optional[str] = None) -> int:
    now = datetime.now(timezone.utc).isoformat()
    accuracy = round((score / total) * 100) if total > 0 else 0
    with get_conn(db_path) as conn:
        cur = conn.execute(
            "INSERT INTO quiz_attempts (score, total, best_streak, accuracy, created_at) VALUES (?, ?, ?, ?, ?)",
            (score, total, best_streak, accuracy, now),
        )
        return int(cur.lastrowid)


def get_quiz_stats(db_path: Optional[str] = None) -> Dict[str, Any]:
    with get_conn(db_path) as conn:
        row = conn.execute(
            "SELECT COUNT(*) AS attempts, AVG(accuracy) AS avg_accuracy, MAX(best_streak) AS top_streak FROM quiz_attempts"
        ).fetchone()
        return {
            "attempts": int(row["attempts"] or 0),
            "avg_accuracy": round(float(row["avg_accuracy"] or 0), 1),
            "top_streak": int(row["top_streak"] or 0),
        }


def get_db_counts(db_path: Optional[str] = None) -> Dict[str, int]:
    with get_conn(db_path) as conn:
        scans = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        reports = conn.execute("SELECT COUNT(*) FROM reported_urls").fetchone()[0]
        blocklist = conn.execute("SELECT COUNT(*) FROM blocklist_cache").fetchone()[0]
        return {"scans": int(scans), "reports": int(reports), "blocklist_entries": int(blocklist)}
