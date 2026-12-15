"""Report lookup (Phase 10 demo PR: contains a deliberate SQL injection)."""

import sqlite3

from app.config import DATABASE_PATH


def find_reports(owner):
    conn = sqlite3.connect(DATABASE_PATH)
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT id, title FROM reports WHERE owner = '" + owner + "'")
        return cursor.fetchall()
    finally:
        conn.close()
