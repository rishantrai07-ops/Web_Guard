"""
Live End-to-End Vulnerability Scan Integration Test
Starts Flask test server on port 5005, runs a full WebGuard scan against the sandbox,
and verifies that all core modules (headers, session, crawler, csrf, sqli, xss, pdf) execute successfully.
"""

import time
import threading
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import app
from database.db import init_db, create_scan, get_scan, get_findings_for_scan
from scanner.engine import ScanEngine
from reports.generator import ReportGenerator
import urllib.request


def run_live_test():
    print("[*] Initializing database...")
    init_db()

    # Start Flask server on port 5005 in a daemon thread
    print("[*] Starting Flask test server on http://127.0.0.1:5005 ...")
    server_thread = threading.Thread(
        target=lambda: app.run(host="127.0.0.1", port=5005, debug=False, use_reloader=False),
        daemon=True
    )
    server_thread.start()

    # Wait for server to come up
    max_wait = 10
    started = False
    for i in range(max_wait):
        try:
            with urllib.request.urlopen("http://127.0.0.1:5005/sandbox", timeout=2) as resp:
                if resp.status == 200:
                    started = True
                    break
        except Exception:
            time.sleep(0.5)

    if not started:
        print("[!] Error: Flask server failed to start within timeout.")
        sys.exit(1)

    print("[+] Flask server is active. Launching WebGuard scan against http://127.0.0.1:5005/sandbox ...")

    target_url = "http://127.0.0.1:5005/sandbox"
    options = {
        "max_pages": 10,
        "max_depth": 2,
        "delay": 0.1,
        "timeout": 5,
        "enable_playwright": True,
        "modules": {
            "headers": True,
            "session": True,
            "csrf": True,
            "sqli": True,
            "xss": True
        }
    }

    scan_id = create_scan(target_url, scan_type="Full Assessment", scan_options=options)
    print(f"[+] Scan #{scan_id} registered. Running ScanEngine...")

    engine = ScanEngine(scan_id=scan_id, target_url=target_url, options=options)
    engine.run()

    # Retrieve completed scan and findings
    scan = get_scan(scan_id)
    findings = get_findings_for_scan(scan_id)

    print("\n" + "=" * 60)
    print(f"Scan #{scan_id} Results Summary:")
    print(f"Status: {scan['status']}")
    print(f"Pages Crawled: {scan['pages_crawled']}")
    print(f"Forms Discovered: {scan['forms_found']}")
    print(f"Total Findings: {scan['total_findings']}")
    print(f"High: {scan['high_count']} | Medium: {scan['medium_count']} | Low: {scan['low_count']} | Info: {scan['info_count']}")
    print(f"Security Health Score: {scan['health_score']}/100")
    print("=" * 60)

    for idx, f in enumerate(findings, 1):
        print(f"  {idx}. [{f['severity']}] [{f['confidence']}] {f['vulnerability_type']} @ {f['parameter']}")

    assert scan["status"] == "Completed", f"Scan status was {scan['status']}, expected Completed"
    assert len(findings) > 0, "Expected at least 1 vulnerability finding"

    # Test PDF report generation on real scan results
    print("\n[*] Generating ReportLab PDF report...")
    report_gen = ReportGenerator(scan_data=scan, findings_data=findings)
    pdf_path = report_gen.generate()
    print(f"[+] PDF generated at: {pdf_path} (Size: {os.path.getsize(pdf_path)} bytes)")

    assert os.path.exists(pdf_path) and os.path.getsize(pdf_path) > 1000, "PDF generation failed or file empty"
    print("\n[SUCCESS] All WebGuard modules executed and validated successfully!")


if __name__ == "__main__":
    run_live_test()
