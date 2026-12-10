"""
WebGuard Database Module
Handles SQLite schema creation, connection management, scan metadata, findings, and analytics queries.
"""

import sqlite3
import os
import json
from datetime import datetime

DB_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(DB_DIR, "webguard.db")


def get_db_connection():
    """Establish and return a SQLite connection with row factory enabled."""
    conn = sqlite3.connect(DB_PATH, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db():
    """Initialize database tables and indexes."""
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target_url TEXT NOT NULL,
        scan_type TEXT DEFAULT 'Full',
        status TEXT DEFAULT 'Running',
        start_time TEXT NOT NULL,
        end_time TEXT,
        pages_crawled INTEGER DEFAULT 0,
        forms_found INTEGER DEFAULT 0,
        high_count INTEGER DEFAULT 0,
        medium_count INTEGER DEFAULT 0,
        low_count INTEGER DEFAULT 0,
        info_count INTEGER DEFAULT 0,
        total_findings INTEGER DEFAULT 0,
        health_score INTEGER DEFAULT 100,
        scan_options TEXT DEFAULT '{}',
        scan_logs TEXT DEFAULT ''
    );
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS findings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL,
        url TEXT NOT NULL,
        vulnerability_type TEXT NOT NULL,
        severity TEXT NOT NULL,
        confidence TEXT NOT NULL,
        parameter TEXT DEFAULT 'N/A',
        evidence TEXT DEFAULT '',
        description TEXT DEFAULT '',
        remediation TEXT DEFAULT '',
        owasp_category TEXT DEFAULT 'N/A',
        cwe_id TEXT DEFAULT 'N/A',
        timestamp TEXT NOT NULL,
        FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE CASCADE
    );
    """)

    cursor.execute("CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(status);")

    conn.commit()
    conn.close()


def create_scan(target_url, scan_type="Full", scan_options=None):
    """Register a new scan in the database and return its ID."""
    conn = get_db_connection()
    cursor = conn.cursor()
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    options_json = json.dumps(scan_options or {})

    cursor.execute("""
    INSERT INTO scans (target_url, scan_type, status, start_time, scan_options, scan_logs)
    VALUES (?, ?, 'Running', ?, ?, ?)
    """, (target_url, scan_type, now_str, options_json, f"[{now_str}] Scan initiated for {target_url}\n"))

    scan_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return scan_id


def append_scan_log(scan_id, message):
    """Append a timestamped log line to the scan record."""
    conn = get_db_connection()
    cursor = conn.cursor()
    now_str = datetime.now().strftime("%H:%M:%S")
    formatted_msg = f"[{now_str}] {message}\n"
    cursor.execute("""
    UPDATE scans 
    SET scan_logs = COALESCE(scan_logs, '') || ?
    WHERE id = ?
    """, (formatted_msg, scan_id))
    conn.commit()
    conn.close()


def add_finding(scan_id, url, vulnerability_type, severity, confidence,
                parameter="N/A", evidence="", description="", remediation="",
                owasp_category="N/A", cwe_id="N/A"):
    """
    Insert a vulnerability finding and atomically update scan finding counters and health score.
    """
    conn = get_db_connection()
    cursor = conn.cursor()
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    cursor.execute("""
    INSERT INTO findings (
        scan_id, url, vulnerability_type, severity, confidence,
        parameter, evidence, description, remediation, owasp_category, cwe_id, timestamp
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (scan_id, url, vulnerability_type, severity, confidence,
          parameter, evidence, description, remediation, owasp_category, cwe_id, now_str))

    finding_id = cursor.lastrowid

    # Update counts in scans table
    col = f"{severity.lower()}_count"
    valid_cols = {"high_count", "medium_count", "low_count", "info_count"}
    if col in valid_cols:
        cursor.execute(f"""
        UPDATE scans 
        SET {col} = {col} + 1,
            total_findings = total_findings + 1
        WHERE id = ?
        """, (scan_id,))

    conn.commit()
    conn.close()
    return finding_id


def update_scan_progress(scan_id, pages_crawled=None, forms_found=None):
    """Update ongoing crawl and form metrics."""
    conn = get_db_connection()
    cursor = conn.cursor()
    updates = []
    params = []
    if pages_crawled is not None:
        updates.append("pages_crawled = ?")
        params.append(pages_crawled)
    if forms_found is not None:
        updates.append("forms_found = ?")
        params.append(forms_found)
    
    if updates:
        params.append(scan_id)
        cursor.execute(f"UPDATE scans SET {', '.join(updates)} WHERE id = ?", params)
        conn.commit()
    conn.close()


def complete_scan(scan_id, status="Completed"):
    """Finalize scan record, compute final health score, and set completion timestamp."""
    conn = get_db_connection()
    cursor = conn.cursor()
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Fetch counts
    cursor.execute("SELECT high_count, medium_count, low_count, info_count FROM scans WHERE id = ?", (scan_id,))
    row = cursor.fetchone()
    if row:
        high = row["high_count"]
        med = row["medium_count"]
        low = row["low_count"]
        info = row["info_count"]
        
        # Security Health Score Calculation (100 base, deductions weighted by severity)
        penalty = (high * 25) + (med * 10) + (low * 3) + (info * 0.5)
        health_score = max(0, min(100, int(100 - penalty)))
    else:
        health_score = 100

    cursor.execute("""
    UPDATE scans 
    SET status = ?,
        end_time = ?,
        health_score = ?
    WHERE id = ?
    """, (status, now_str, health_score, scan_id))

    conn.commit()
    conn.close()


def get_scan(scan_id):
    """Retrieve full details of a single scan."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM scans WHERE id = ?", (scan_id,))
    scan = cursor.fetchone()
    conn.close()
    return dict(scan) if scan else None


def get_all_scans(limit=100):
    """Retrieve a list of recent scans."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,))
    scans = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return scans


def get_findings_for_scan(scan_id, severity=None):
    """Retrieve all findings for a given scan, optionally filtered by severity."""
    conn = get_db_connection()
    cursor = conn.cursor()
    if severity:
        cursor.execute("""
        SELECT * FROM findings 
        WHERE scan_id = ? AND LOWER(severity) = LOWER(?)
        ORDER BY 
            CASE severity 
                WHEN 'High' THEN 1 
                WHEN 'Medium' THEN 2 
                WHEN 'Low' THEN 3 
                ELSE 4 
            END, id ASC
        """, (scan_id, severity))
    else:
        cursor.execute("""
        SELECT * FROM findings 
        WHERE scan_id = ? 
        ORDER BY 
            CASE severity 
                WHEN 'High' THEN 1 
                WHEN 'Medium' THEN 2 
                WHEN 'Low' THEN 3 
                ELSE 4 
            END, id ASC
        """, (scan_id,))
    findings = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return findings


def get_dashboard_summary():
    """
    Compute aggregate metrics across all scans for the main cybersecurity dashboard:
    - total scans
    - total findings
    - severity distribution
    - vulnerability type distribution
    - average health score
    - recent scans list
    """
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) AS total_scans FROM scans")
    total_scans = cursor.fetchone()["total_scans"]

    cursor.execute("SELECT COUNT(*) AS total_findings FROM findings")
    total_findings = cursor.fetchone()["total_findings"]

    cursor.execute("SELECT AVG(health_score) AS avg_health FROM scans WHERE status = 'Completed'")
    avg_health_row = cursor.fetchone()["avg_health"]
    avg_health = round(avg_health_row, 1) if avg_health_row is not None else 100.0

    cursor.execute("""
    SELECT 
        SUM(high_count) AS total_high,
        SUM(medium_count) AS total_medium,
        SUM(low_count) AS total_low,
        SUM(info_count) AS total_info
    FROM scans
    """)
    sev_counts = cursor.fetchone()
    total_high = sev_counts["total_high"] or 0
    total_medium = sev_counts["total_medium"] or 0
    total_low = sev_counts["total_low"] or 0
    total_info = sev_counts["total_info"] or 0

    cursor.execute("""
    SELECT vulnerability_type, COUNT(*) as count 
    FROM findings 
    GROUP BY vulnerability_type 
    ORDER BY count DESC 
    LIMIT 6
    """)
    vuln_types = [dict(r) for r in cursor.fetchall()]

    cursor.execute("""
    SELECT * FROM scans 
    ORDER BY id DESC 
    LIMIT 6
    """)
    recent_scans = [dict(r) for r in cursor.fetchall()]

    conn.close()
    return {
        "total_scans": total_scans,
        "total_findings": total_findings,
        "avg_health": avg_health,
        "total_high": total_high,
        "total_medium": total_medium,
        "total_low": total_low,
        "total_info": total_info,
        "vuln_types": vuln_types,
        "recent_scans": recent_scans
    }


def delete_scan(scan_id):
    """Delete a scan and all its cascaded findings."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
    conn.commit()
    conn.close()
