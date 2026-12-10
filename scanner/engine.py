"""
WebGuard Unified Scan Engine
Coordinates the multi-phase vulnerability assessment process:
Crawling -> Headers Audit -> Session Audit -> Form Extraction -> CSRF Analysis -> SQLi & XSS Probing -> Playwright DOM Verification.
"""

import threading
import logging
from urllib.parse import urlparse
from database.db import (
    get_scan,
    append_scan_log,
    add_finding,
    update_scan_progress,
    complete_scan
)
from scanner.crawler import WebCrawler
from scanner.headers import HeaderAnalyzer
from scanner.session import SessionAnalyzer
from scanner.csrf import CSRFAnalyzer
from scanner.sqli import SQLInjectionDetector
from scanner.xss import XSSDetector

logger = logging.getLogger("WebGuard.Engine")


class ScanEngine:
    """
    Main orchestration engine executing asynchronous, multi-phase vulnerability scans.
    """

    def __init__(self, scan_id, target_url, options=None):
        self.scan_id = scan_id
        self.target_url = target_url
        self.options = options or {}
        
        # Scan parameters with safe defaults
        self.max_pages = int(self.options.get("max_pages", 15))
        self.max_depth = int(self.options.get("max_depth", 2))
        self.delay = float(self.options.get("delay", 0.3))
        self.timeout = int(self.options.get("timeout", 7))
        self.enable_playwright = bool(self.options.get("enable_playwright", True))
        
        # Enabled modules
        self.modules = self.options.get("modules", {
            "headers": True,
            "session": True,
            "csrf": True,
            "sqli": True,
            "xss": True
        })

    def log(self, message):
        """Append log line to database and logger."""
        logger.info(f"[Scan #{self.scan_id}] {message}")
        try:
            append_scan_log(self.scan_id, message)
        except Exception as e:
            logger.error(f"Failed to write log to DB: {e}")

    def record_finding(self, finding_dict):
        """Persist finding into database."""
        try:
            add_finding(
                scan_id=self.scan_id,
                url=finding_dict["url"],
                vulnerability_type=finding_dict["vulnerability_type"],
                severity=finding_dict["severity"],
                confidence=finding_dict["confidence"],
                parameter=finding_dict.get("parameter", "N/A"),
                evidence=finding_dict.get("evidence", ""),
                description=finding_dict.get("description", ""),
                remediation=finding_dict.get("remediation", ""),
                owasp_category=finding_dict.get("owasp_category", "N/A"),
                cwe_id=finding_dict.get("cwe_id", "N/A")
            )
        except Exception as e:
            self.log(f"Error saving finding: {str(e)}")

    def run(self):
        """Execute the full vulnerability scan pipeline."""
        try:
            self.log(f"=== WebGuard Security Assessment Initialized for {self.target_url} ===")
            self.log(f"Config: Max Pages={self.max_pages}, Max Depth={self.max_depth}, Delay={self.delay}s, Playwright={self.enable_playwright}")

            # -------------------------------------------------------------
            # Phase 1: HTTP Security Headers Analysis
            # -------------------------------------------------------------
            if self.modules.get("headers", True):
                self.log("Phase 1/5: Auditing HTTP Response Headers & Transport Security...")
                header_scanner = HeaderAnalyzer(timeout=self.timeout, log_callback=self.log)
                header_findings = header_scanner.analyze(self.target_url)
                for f in header_findings:
                    self.record_finding(f)
                self.log(f"Headers phase complete. {len(header_findings)} issues identified.")

            # -------------------------------------------------------------
            # Phase 2: Session and Cookie Security Analysis
            # -------------------------------------------------------------
            if self.modules.get("session", True):
                self.log("Phase 2/5: Inspecting Cookie Policies and Session Configuration...")
                session_scanner = SessionAnalyzer(timeout=self.timeout, log_callback=self.log)
                session_findings = session_scanner.analyze(self.target_url)
                for f in session_findings:
                    self.record_finding(f)
                self.log(f"Session phase complete. {len(session_findings)} issues identified.")

            # -------------------------------------------------------------
            # Phase 3: Web Crawling & Discovery
            # -------------------------------------------------------------
            self.log("Phase 3/5: Crawling internal pages and extracting HTML forms...")
            crawler = WebCrawler(
                target_url=self.target_url,
                max_pages=self.max_pages,
                max_depth=self.max_depth,
                delay=self.delay,
                timeout=self.timeout,
                log_callback=self.log
            )
            crawl_results = crawler.crawl()
            crawled_urls = crawl_results.get("urls", [])
            forms = crawl_results.get("forms", [])

            update_scan_progress(self.scan_id, pages_crawled=len(crawled_urls), forms_found=len(forms))
            self.log(f"Crawling complete: Discovered {len(crawled_urls)} pages and {len(forms)} HTML forms.")

            # -------------------------------------------------------------
            # Phase 4: Cross-Site Request Forgery (CSRF) Analysis
            # -------------------------------------------------------------
            if self.modules.get("csrf", True) and forms:
                self.log("Phase 4/5: Analyzing HTML forms for Anti-CSRF protection...")
                csrf_scanner = CSRFAnalyzer(log_callback=self.log)
                csrf_findings = csrf_scanner.analyze_all_forms(forms)
                for f in csrf_findings:
                    self.record_finding(f)
                self.log(f"CSRF phase complete. {len(csrf_findings)} issues identified.")

            # -------------------------------------------------------------
            # Phase 5: Injection Testing (SQLi & XSS)
            # -------------------------------------------------------------
            if self.modules.get("sqli", True) or self.modules.get("xss", True):
                self.log("Phase 5/5: Running safe, non-destructive Injection Analysis (SQLi & Reflected XSS)...")
                
                sqli_scanner = SQLInjectionDetector(
                    timeout=self.timeout,
                    delay=self.delay,
                    log_callback=self.log
                ) if self.modules.get("sqli", True) else None

                xss_scanner = XSSDetector(
                    timeout=self.timeout,
                    delay=self.delay,
                    enable_playwright=self.enable_playwright,
                    log_callback=self.log
                ) if self.modules.get("xss", True) else None

                # Test crawled URLs query parameters
                for page_url in crawled_urls:
                    if "?" in page_url:
                        if sqli_scanner:
                            for f in sqli_scanner.test_url_parameters(page_url):
                                self.record_finding(f)
                        if xss_scanner:
                            for f in xss_scanner.test_url_parameters(page_url):
                                self.record_finding(f)

                # Test extracted form inputs
                for form in forms:
                    if form.get("skip_fuzzing"):
                        self.log(f"Skipping active injection probes on administrative/action form: {form.get('action_url')}")
                        continue
                    if sqli_scanner:
                        for f in sqli_scanner.test_form_inputs(form):
                            self.record_finding(f)
                    if xss_scanner:
                        for f in xss_scanner.test_form_inputs(form):
                            self.record_finding(f)

                self.log("Injection testing phase complete.")

            # -------------------------------------------------------------
            # Scan Finalization
            # -------------------------------------------------------------
            self.log("=== Vulnerability Assessment Completed Successfully ===")
            complete_scan(self.scan_id, status="Completed")

        except Exception as e:
            self.log(f"Scan aborted due to critical error: {str(e)}")
            logger.exception("Scan failure:")
            complete_scan(self.scan_id, status="Failed")


def start_async_scan(scan_id, target_url, options=None):
    """Launch scan execution in a dedicated background worker thread."""
    engine = ScanEngine(scan_id, target_url, options)
    worker = threading.Thread(target=engine.run, daemon=True, name=f"ScanWorker-{scan_id}")
    worker.start()
    return worker
