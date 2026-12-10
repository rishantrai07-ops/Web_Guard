"""
Comprehensive WebGuard Automated Verification Test Suite
Validates database operations, security analyzers, ReportLab PDF generation,
Flask web endpoints, and end-to-end scanning against the sandbox.
"""

import os
import sys
import unittest
from io import BytesIO

# Ensure project root is in sys.path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from database.db import (
    init_db, create_scan, append_scan_log, add_finding,
    complete_scan, get_scan, get_all_scans, get_findings_for_scan,
    get_dashboard_summary, delete_scan
)
from scanner.crawler import WebCrawler
from scanner.headers import HeaderAnalyzer
from scanner.session import SessionAnalyzer
from scanner.csrf import CSRFAnalyzer
from scanner.sqli import SQLInjectionDetector
from scanner.xss import XSSDetector
from reports.generator import ReportGenerator
from app import app


class WebGuardTestSuite(unittest.TestCase):
    """Automated integration test cases for all WebGuard core modules."""

    @classmethod
    def setUpClass(cls):
        init_db()
        app.config["TESTING"] = True
        cls.client = app.test_client()

    def test_01_database_lifecycle(self):
        """Test full SQLite lifecycle: create scan, add findings, compute health, query summary."""
        scan_id = create_scan("http://test.local", scan_type="Unit Test")
        self.assertIsInstance(scan_id, int)

        append_scan_log(scan_id, "Test log line 1")
        append_scan_log(scan_id, "Test log line 2")

        # Add findings across severities
        f1 = add_finding(
            scan_id=scan_id,
            url="http://test.local/login",
            vulnerability_type="SQL Injection",
            severity="High",
            confidence="Confirmed",
            parameter="username",
            evidence="DBMS syntax error matched",
            description="SQL injection in login form",
            remediation="Use prepared statements",
            owasp_category="A03:2021-Injection",
            cwe_id="CWE-89"
        )
        self.assertGreater(f1, 0)

        f2 = add_finding(
            scan_id=scan_id,
            url="http://test.local/contact",
            vulnerability_type="Missing Anti-CSRF Token",
            severity="Medium",
            confidence="Confirmed",
            parameter="Form [contact_form]",
            evidence="No CSRF token present",
            description="POST form lacks token",
            remediation="Implement synchronizer tokens",
            owasp_category="A01:2021-Broken Access Control",
            cwe_id="CWE-352"
        )
        self.assertGreater(f2, 0)

        complete_scan(scan_id, status="Completed")

        scan = get_scan(scan_id)
        self.assertEqual(scan["status"], "Completed")
        self.assertEqual(scan["high_count"], 1)
        self.assertEqual(scan["medium_count"], 1)
        self.assertEqual(scan["total_findings"], 2)
        # Health score: 100 - (1*25 + 1*10) = 65
        self.assertEqual(scan["health_score"], 65)

        findings = get_findings_for_scan(scan_id)
        self.assertEqual(len(findings), 2)

        summary = get_dashboard_summary()
        self.assertGreaterEqual(summary["total_scans"], 1)
        self.assertGreaterEqual(summary["total_findings"], 2)

    def test_02_csrf_analyzer(self):
        """Test CSRF analyzer on vulnerable form vs protected form."""
        analyzer = CSRFAnalyzer()

        # Vulnerable form (POST without token)
        vuln_form = {
            "source_url": "http://example.com/transfer",
            "action_url": "http://example.com/transfer",
            "method": "POST",
            "inputs": [{"name": "amount", "type": "text", "value": "100"}]
        }
        findings = analyzer.analyze_form(vuln_form)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["vulnerability_type"], "Missing Anti-CSRF Token in State-Changing Form")

        # Protected form (POST with token)
        safe_form = {
            "source_url": "http://example.com/transfer",
            "action_url": "http://example.com/transfer",
            "method": "POST",
            "inputs": [
                {"name": "amount", "type": "text", "value": "100"},
                {"name": "csrf_token", "type": "hidden", "value": "d8a7c2b4e5f60183"}
            ]
        }
        findings_safe = analyzer.analyze_form(safe_form)
        self.assertEqual(len(findings_safe), 0)

    def test_03_sqli_signature_matching(self):
        """Test SQL injection signature matcher against known DBMS error texts."""
        detector = SQLInjectionDetector()
        
        # MySQL error
        mysql_err = detector._match_db_errors("Fatal error: You have an error in your SQL syntax near '1' at line 1")
        self.assertIsNotNone(mysql_err)

        # SQLite error
        sqlite_err = detector._match_db_errors("OperationalError: near \"'\": syntax error")
        self.assertIsNotNone(sqlite_err)

        # Clean text
        clean = detector._match_db_errors("Welcome to our homepage! Everything is working normally.")
        self.assertIsNone(clean)

    def test_04_xss_reflection_analysis(self):
        """Test XSS analyzer context recognition on safe vs unencoded reflections."""
        detector = XSSDetector()
        marker = "wgxss_abc123"

        # Raw unencoded tag reflection
        raw_probe = f"{marker}<wg_{marker}>"
        response_html = f"<html><body>Search query: {raw_probe}</body></html>"
        reflection = detector._analyze_reflection_context(response_html, marker, raw_probe)
        self.assertIsNotNone(reflection)
        self.assertEqual(reflection["confidence"], "Confirmed")

        # Safely encoded reflection
        encoded_html = f"<html><body>Search query: {marker}&lt;wg_{marker}&gt;</body></html>"
        safe_reflection = detector._analyze_reflection_context(encoded_html, marker, raw_probe)
        self.assertIsNone(safe_reflection)

    def test_05_crawler_domain_and_form_parsing(self):
        """Test crawler URL normalization, domain boundaries, and form parser."""
        crawler = WebCrawler("http://example.com/app/index.html")
        self.assertTrue(crawler._is_same_domain("http://example.com/about"))
        self.assertTrue(crawler._is_same_domain("http://sub.example.com/api"))
        self.assertFalse(crawler._is_same_domain("http://attacker.com/malicious"))

        test_html = """
        <html>
            <body>
                <a href="/internal-page">Internal Link</a>
                <a href="https://external.com">External Link</a>
                <form action="/login" method="POST" id="loginForm">
                    <input type="text" name="user" value="admin">
                    <input type="password" name="pass" value="">
                </form>
            </body>
        </html>
        """
        forms = crawler.extract_forms("http://example.com/page", test_html)
        self.assertEqual(len(forms), 1)
        self.assertEqual(forms[0]["action_url"], "http://example.com/login")
        self.assertEqual(forms[0]["method"], "POST")
        self.assertEqual(len(forms[0]["inputs"]), 2)

    def test_06_pdf_report_generator(self):
        """Test ReportLab PDF generation to ensure valid, non-empty PDF binary creation."""
        scan_data = {
            "id": 999,
            "target_url": "http://demo.example.com",
            "health_score": 75,
            "start_time": "2026-11-02 12:00:00",
            "end_time": "2026-11-02 12:05:00",
            "pages_crawled": 8,
            "forms_found": 3
        }
        findings_data = [
            {
                "url": "http://demo.example.com/search",
                "parameter": "q",
                "vulnerability_type": "Reflected Cross-Site Scripting (XSS)",
                "severity": "High",
                "confidence": "Confirmed",
                "evidence": "Injected probe reflected verbatim in body context: <wg_test>",
                "description": "User input reflected without context-aware output encoding.",
                "remediation": "Implement HTML entity encoding and strict Content-Security-Policy.",
                "owasp_category": "A03:2021-Injection",
                "cwe_id": "CWE-79"
            },
            {
                "url": "http://demo.example.com",
                "parameter": "Header: Content-Security-Policy",
                "vulnerability_type": "Missing Content-Security-Policy (CSP)",
                "severity": "Medium",
                "confidence": "Confirmed",
                "evidence": "No CSP header found in response.",
                "description": "CSP header restricts unauthorized resource loading.",
                "remediation": "Add Content-Security-Policy header.",
                "owasp_category": "A05:2021-Security Misconfiguration",
                "cwe_id": "CWE-1021"
            }
        ]

        generator = ReportGenerator(scan_data, findings_data)
        pdf_path = generator.generate()
        self.assertTrue(os.path.exists(pdf_path))
        self.assertGreater(os.path.getsize(pdf_path), 1000)

        # Verify PDF magic bytes
        with open(pdf_path, "rb") as f:
            header = f.read(5)
            self.assertEqual(header, b"%PDF-")

    def test_07_flask_routes_and_sandbox(self):
        """Test Flask web routes, status codes, and test sandbox endpoints."""
        # Dashboard
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Security Operations Dashboard", resp.data)

        # History
        resp = self.client.get("/history")
        self.assertEqual(resp.status_code, 200)

        # New Scan GET
        resp = self.client.get("/scan/new")
        self.assertEqual(resp.status_code, 200)

        # Sandbox Home
        resp = self.client.get("/sandbox")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Built-In Security Test Target Sandbox", resp.data)

        # Sandbox Search (reflected parameter)
        resp = self.client.get("/sandbox/search?q=WebGuardTest")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"WebGuardTest", resp.data)

        # Sandbox Profile (quote error trigger)
        resp = self.client.get("/sandbox/profile?id=1'")
        self.assertEqual(resp.status_code, 500)
        self.assertIn(b"syntax error", resp.data)

        # Sandbox Profile (normal)
        resp = self.client.get("/sandbox/profile?id=1")
        self.assertEqual(resp.status_code, 200)

        # API Status for non-existent scan
        resp = self.client.get("/api/scan/99999/status")
        self.assertEqual(resp.status_code, 404)


if __name__ == "__main__":
    unittest.main()
