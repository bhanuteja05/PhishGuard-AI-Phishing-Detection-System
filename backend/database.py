import json
import logging
import os
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DB_PATH = BASE_DIR / "phishguard.db"
LOG_DIR = BASE_DIR / "logs"
LOG_FILE = LOG_DIR / "phishguard.log"

LOG_DIR.mkdir(exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(LOG_FILE),
        logging.StreamHandler(),
    ],
)

logger = logging.getLogger("phishguard")


def get_db_path() -> Path:
    override = os.getenv("PHISHGUARD_DB_PATH")
    return Path(override) if override else DEFAULT_DB_PATH


def _get_conn() -> sqlite3.Connection:
    db_path = get_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    return sqlite3.connect(db_path, detect_types=sqlite3.PARSE_DECLTYPES)


def init_db() -> None:
    conn = _get_conn()
    try:
        cur = conn.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                classification TEXT NOT NULL,
                threat_score INTEGER NOT NULL,
                details TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


def log_scan(
    url: str,
    classification: str,
    threat_score: int,
    details: Dict[str, Any],
    timestamp: datetime,
) -> None:
    conn = _get_conn()
    try:
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO scans (url, classification, threat_score, details, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (url, classification, threat_score, json.dumps(details), timestamp.isoformat()),
        )
        conn.commit()

        logger.info(
            "Scan logged",
            extra={
                "url": url,
                "classification": classification,
                "threat_score": threat_score,
            },
        )
    finally:
        conn.close()


def get_scan_history(limit: int = 20) -> List[Dict[str, Any]]:
    conn = _get_conn()
    try:
        cur = conn.cursor()
        cur.execute(
            """
            SELECT url, classification, threat_score, details, created_at
            FROM scans
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        )
        rows = cur.fetchall()
    finally:
        conn.close()

    results: List[Dict[str, Any]] = []
    for row in rows:
        url, classification, threat_score, details_json, created_at = row
        try:
            details = json.loads(details_json)
        except json.JSONDecodeError:
            details = {}
        ts = datetime.fromisoformat(created_at) if isinstance(created_at, str) else created_at
        results.append(
            {
                "url": url,
                "classification": classification,
                "threat_score": threat_score,
                "details": details,
                "timestamp": ts,
            }
        )
    return results


def get_scan_stats() -> Dict[str, Any]:
    conn = _get_conn()
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT classification, COUNT(*) FROM scans GROUP BY classification"
        )
        rows = cur.fetchall()
    finally:
        conn.close()

    counts = {"SAFE": 0, "SUSPICIOUS": 0, "PHISHING": 0}
    for cls, count in rows:
        if cls in counts:
            counts[cls] = int(count)
    return {"total_scans": sum(counts.values()), "breakdown": counts}
