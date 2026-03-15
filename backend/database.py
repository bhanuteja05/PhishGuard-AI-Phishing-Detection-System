import json
import logging
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "phishguard.db"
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


def _get_conn() -> sqlite3.Connection:
    return sqlite3.connect(DB_PATH, detect_types=sqlite3.PARSE_DECLTYPES)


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
                created_at TIMESTAMP NOT NULL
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
            (url, classification, threat_score, json.dumps(details), timestamp),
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
            ORDER BY created_at DESC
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
        results.append(
            {
                "url": url,
                "classification": classification,
                "threat_score": threat_score,
                "details": details,
                "timestamp": created_at,
            }
        )
    return results

