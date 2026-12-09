
import sqlite3
import json
from datetime import datetime


DATABASE_NAME = "securescan.db"


def init_db():
    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            website TEXT NOT NULL,
            scanned_at TEXT NOT NULL,
            score INTEGER,
            grade TEXT,
            results TEXT,
            recommendations TEXT
        )
    """)

    connection.commit()
    connection.close()


def save_scan(website, results, score_data, recommendations):
    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO scans
        (website, scanned_at, score, grade, results, recommendations)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        website,
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        score_data.get("score", 0),
        score_data.get("grade", "N/A"),
        json.dumps(results),
        json.dumps(recommendations)
    ))

    connection.commit()
    connection.close()


def get_scan_history():
    connection = sqlite3.connect(DATABASE_NAME)
    connection.row_factory = sqlite3.Row

    cursor = connection.cursor()

    cursor.execute("""
        SELECT id, website, scanned_at, score, grade
        FROM scans
        ORDER BY id DESC
    """)

    scans = [dict(row) for row in cursor.fetchall()]

    connection.close()
    return scans

def get_scan_by_id(scan_id):
    connection = sqlite3.connect(DATABASE_NAME)
    connection.row_factory = sqlite3.Row

    cursor = connection.cursor()

    cursor.execute(
        "SELECT * FROM scans WHERE id = ?",
        (scan_id,)
    )

    row = cursor.fetchone()
    connection.close()

    if row is None:
        return None

    scan = dict(row)

    scan["results"] = json.loads(scan["results"])
    scan["recommendations"] = json.loads(scan["recommendations"])

    return scan

def delete_scan(scan_id):
    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()

    cursor.execute(
        "DELETE FROM scans WHERE id = ?",
        (scan_id,)
    )

    connection.commit()
    deleted = cursor.rowcount

    connection.close()
    return deleted

def delete_all_scans():
    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()

    cursor.execute("DELETE FROM scans")

    connection.commit()
    deleted = cursor.rowcount

    connection.close()
    return deleted

def get_all_scans_for_comparison():
    connection = sqlite3.connect(DATABASE_NAME)
    connection.row_factory = sqlite3.Row

    cursor = connection.cursor()

    cursor.execute("""
        SELECT *
        FROM scans
        ORDER BY id DESC
    """)

    rows = cursor.fetchall()
    connection.close()

    scans = []

    for row in rows:
        scan = dict(row)
        scan["results"] = json.loads(scan["results"])
        scan["recommendations"] = json.loads(
            scan["recommendations"]
        )
        scans.append(scan)

    return scans
