"""
WebGuard SQL Injection Detection Module
Detects SQL Injection vulnerabilities safely and non-destructively using syntax probe markers
and database error signature matching. Does not perform data extraction or destructive queries.
"""

import re
import copy
import time
import logging
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
import requests

logger = logging.getLogger("WebGuard.SQLi")

# Comprehensive database error signatures across major DBMS engines
SQL_ERROR_PATTERNS = [
    # MySQL / MariaDB
    r"you have an error in your sql syntax",
    r"check the manual that corresponds to your (mysql|mariadb) server version",
    r"myql_fetch_array\(\)",
    r"valid mysql result",
    r"com\.mysql\.jdbc\.exceptions",
    # PostgreSQL
    r"postgresql.*?error",
    r"warning: pg_.*?\(\)",
    r"syntax error at or near",
    r"pg_query\(\) \[:",
    r"org\.postgresql\.util\.psqlexception",
    # SQLite
    r"sqlite3\.operationalerror",
    r"sqlite_error",
    r"unrecognized token:",
    r"near \".*?\": syntax error",
    # Microsoft SQL Server
    r"unclosed quotation mark before the character string",
    r"line \d+: incorrect syntax near",
    r"microsoft ole db provider for sql server",
    r"com\.microsoft\.sqlserver\.jdbc",
    # Oracle
    r"ora-00933: sql command not properly ended",
    r"ora-01756: quoted string not properly terminated",
    r"quoted string not properly terminated",
    # Generic ODBC / JDBC / Access
    r"syntax error in query or predicate",
    r"driver.*?sql[\-_ ]*server",
    r"unhandled sqlexception",
    r"dbms.*?syntax"
]

SAFE_SQLI_PAYLOADS = [
    # Single quote error probe
    {"name": "Single Quote Probe", "input": "'", "type": "error_probe"},
    # Double quote error probe
    {"name": "Double Quote Probe", "input": '"', "type": "error_probe"},
    # Benign Boolean True probe
    {"name": "Boolean True Probe", "input": "' OR '1'='1", "type": "boolean_true"},
    # Benign Boolean False probe
    {"name": "Boolean False Probe", "input": "' AND '1'='2", "type": "boolean_false"}
]


class SQLInjectionDetector:
    """
    Non-destructive SQL Injection analyzer for query parameters and form fields.
    """

    def __init__(self, timeout=7, delay=0.3, log_callback=None):
        self.timeout = timeout
        self.delay = delay
        self.log_callback = log_callback or (lambda msg: None)
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "WebGuard-Security-Auditor/1.0 (+https://owasp.org; Authorized-Assessment)"
        })

    def _log(self, message):
        logger.info(message)
        self.log_callback(message)

    def _match_db_errors(self, response_text):
        """Scan response text against known database syntax error signatures."""
        if not response_text:
            return None
        text_lower = response_text.lower()
        for pattern in SQL_ERROR_PATTERNS:
            match = re.search(pattern, text_lower, re.IGNORECASE)
            if match:
                # Return snippet of matched error
                start = max(0, match.start() - 30)
                end = min(len(text_lower), match.end() + 50)
                snippet = response_text[start:end].strip()
                return snippet
        return None

    def test_url_parameters(self, url):
        """
        Extract query parameters from URL and test each with safe test probes.
        """
        findings = []
        parsed = urlparse(url)
        params = parse_qs(parsed.query, keep_blank_values=True)

        if not params:
            return findings

        self._log(f"Testing URL parameters for SQLi on: {url}")

        # Baseline request
        try:
            baseline_resp = self.session.get(url, timeout=self.timeout, verify=False)
            baseline_status = baseline_resp.status_code
            baseline_text = baseline_resp.text
            baseline_len = len(baseline_text)
        except Exception as e:
            self._log(f"Failed baseline request for {url}: {str(e)}")
            return findings

        # Test each parameter independently
        for param_name, param_values in params.items():
            orig_val = param_values[0] if param_values else ""

            for probe in SAFE_SQLI_PAYLOADS:
                if self.delay > 0:
                    time.sleep(self.delay)

                test_params = copy.deepcopy(params)
                test_params[param_name] = [orig_val + probe["input"]]
                new_query = urlencode(test_params, doseq=True)
                test_url = urlunparse((
                    parsed.scheme,
                    parsed.netloc,
                    parsed.path,
                    parsed.params,
                    new_query,
                    parsed.fragment
                ))

                try:
                    resp = self.session.get(test_url, timeout=self.timeout, verify=False)
                    db_error = self._match_db_errors(resp.text)

                    # Scenario 1: Explicit DB Error Signature -> CONFIRMED
                    if db_error and not self._match_db_errors(baseline_text):
                        findings.append({
                            "url": url,
                            "parameter": param_name,
                            "vulnerability_type": "SQL Injection",
                            "severity": "High",
                            "confidence": "Confirmed",
                            "evidence": f"Probe: {probe['input']}\nTriggered Database Error:\n\"{db_error}\"",
                            "description": (
                                f"Parameter '{param_name}' is vulnerable to SQL Injection. "
                                "A safe non-destructive test input resulted in an unhandled database error message "
                                "leaking backend query syntax."
                            ),
                            "remediation": (
                                "1. Use parameterized queries (Prepared Statements) with bound parameters for all database access.\n"
                                "2. Utilize established Object Relational Mapping (ORM) frameworks like SQLAlchemy, Hibernate, or Entity Framework.\n"
                                "3. Never concatenate or interpolate user input directly into SQL queries.\n"
                                "4. Disable detailed database error disclosure in production environments."
                            ),
                            "owasp_category": "A03:2021-Injection",
                            "cwe_id": "CWE-89"
                        })
                        self._log(f"[!] CONFIRMED SQLi found in parameter '{param_name}' on {url}")
                        break  # Found confirmed finding for this parameter

                    # Scenario 2: Severe HTTP 500 Differential on Quote -> SUSPECTED
                    elif probe["type"] == "error_probe" and resp.status_code == 500 and baseline_status == 200:
                        findings.append({
                            "url": url,
                            "parameter": param_name,
                            "vulnerability_type": "SQL Injection (Suspected)",
                            "severity": "High",
                            "confidence": "Suspected",
                            "evidence": (
                                f"Probe: {probe['input']}\n"
                                f"Baseline Status: HTTP {baseline_status} (Length {baseline_len})\n"
                                f"Probe Status: HTTP {resp.status_code} Internal Server Error"
                            ),
                            "description": (
                                f"Parameter '{param_name}' caused an unhandled internal server error (HTTP 500) "
                                "when injected with a quote probe, whereas normal requests succeed. "
                                "This indicates possible unhandled database query failure."
                            ),
                            "remediation": (
                                "Review the database query handling for this parameter and replace any dynamic SQL construction "
                                "with parameterized queries and prepared statements."
                            ),
                            "owasp_category": "A03:2021-Injection",
                            "cwe_id": "CWE-89"
                        })
                        self._log(f"[?] SUSPECTED SQLi (HTTP 500) in parameter '{param_name}' on {url}")
                        break

                except requests.exceptions.RequestException as e:
                    self._log(f"Request error during SQLi test on {url}: {str(e)}")

        return findings

    def test_form_inputs(self, form_data):
        """
        Test HTML form inputs (GET or POST) using non-destructive SQLi probes.
        """
        findings = []
        action_url = form_data.get("action_url")
        method = form_data.get("method", "POST").upper()
        inputs = form_data.get("inputs", [])

        if not inputs or not action_url:
            return findings

        self._log(f"Testing Form inputs ({method}) for SQLi on: {action_url}")

        # Construct baseline payload
        base_data = {}
        for inp in inputs:
            name = inp.get("name")
            val = inp.get("value", "")
            if not val:
                val = "testuser" if "user" in name.lower() else "1"
            base_data[name] = val

        # Baseline request
        try:
            if method == "POST":
                baseline_resp = self.session.post(action_url, data=base_data, timeout=self.timeout, verify=False)
            else:
                baseline_resp = self.session.get(action_url, params=base_data, timeout=self.timeout, verify=False)
            baseline_text = baseline_resp.text
            baseline_status = baseline_resp.status_code
        except Exception as e:
            self._log(f"Failed baseline form submission for {action_url}: {str(e)}")
            return findings

        # Test each input field
        for target_inp in inputs:
            param_name = target_inp.get("name")
            orig_val = base_data.get(param_name, "test")

            for probe in SAFE_SQLI_PAYLOADS:
                if self.delay > 0:
                    time.sleep(self.delay)

                test_data = copy.deepcopy(base_data)
                test_data[param_name] = str(orig_val) + probe["input"]

                try:
                    if method == "POST":
                        resp = self.session.post(action_url, data=test_data, timeout=self.timeout, verify=False)
                    else:
                        resp = self.session.get(action_url, params=test_data, timeout=self.timeout, verify=False)

                    db_error = self._match_db_errors(resp.text)

                    if db_error and not self._match_db_errors(baseline_text):
                        findings.append({
                            "url": action_url,
                            "parameter": f"Form Field: {param_name} ({method})",
                            "vulnerability_type": "SQL Injection",
                            "severity": "High",
                            "confidence": "Confirmed",
                            "evidence": f"Form Method: {method}\nField: {param_name}\nProbe: {probe['input']}\nTriggered Database Error:\n\"{db_error}\"",
                            "description": (
                                f"Form input field '{param_name}' submitted to '{action_url}' is vulnerable to SQL Injection. "
                                "A safe non-destructive test input triggered an unhandled database error message."
                            ),
                            "remediation": (
                                "1. Use parameterized queries (Prepared Statements) with bound parameters for all database access.\n"
                                "2. Avoid dynamic SQL query construction with user-supplied form fields.\n"
                                "3. Enforce strict server-side type and length validation."
                            ),
                            "owasp_category": "A03:2021-Injection",
                            "cwe_id": "CWE-89"
                        })
                        self._log(f"[!] CONFIRMED SQLi found in form input '{param_name}' on {action_url}")
                        break

                    elif probe["type"] == "error_probe" and resp.status_code == 500 and baseline_status == 200:
                        findings.append({
                            "url": action_url,
                            "parameter": f"Form Field: {param_name} ({method})",
                            "vulnerability_type": "SQL Injection (Suspected)",
                            "severity": "High",
                            "confidence": "Suspected",
                            "evidence": (
                                f"Form Method: {method}\n"
                                f"Field: {param_name}\n"
                                f"Probe: {probe['input']}\n"
                                f"Response: HTTP 500 (Baseline HTTP {baseline_status})"
                            ),
                            "description": (
                                f"Form field '{param_name}' triggered an unhandled HTTP 500 error on quote injection, "
                                "suggesting query execution failure on the database backend."
                            ),
                            "remediation": "Audit the backend database query and implement parameterized prepared statements.",
                            "owasp_category": "A03:2021-Injection",
                            "cwe_id": "CWE-89"
                        })
                        self._log(f"[?] SUSPECTED SQLi (HTTP 500) in form input '{param_name}' on {action_url}")
                        break

                except requests.exceptions.RequestException as e:
                    self._log(f"Request error during form SQLi test on {action_url}: {str(e)}")

        return findings
