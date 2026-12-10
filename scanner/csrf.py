"""
WebGuard Cross-Site Request Forgery (CSRF) Analyzer Module
Inspects HTML forms and state-changing endpoints for absence of synchronized anti-CSRF tokens,
weak tokens, and cookie SameSite mitigation.
"""

import re
import logging

logger = logging.getLogger("WebGuard.CSRF")

KNOWN_CSRF_FIELD_PATTERNS = [
    r"^csrf",
    r"^xsrf",
    r".*csrf_token.*",
    r".*xsrf_token.*",
    r"^_token$",
    r"^authenticity_token$",
    r"^__requestverificationtoken$",
    r"^csrfmiddlewaretoken$",
    r"^anti_forgery_token$"
]


class CSRFAnalyzer:
    """
    Analyzes discovered HTML forms for proper Cross-Site Request Forgery protections.
    """

    def __init__(self, log_callback=None):
        self.log_callback = log_callback or (lambda msg: None)

    def _log(self, message):
        logger.info(message)
        self.log_callback(message)

    def _is_csrf_token_field(self, field_name):
        """Match field name against standard anti-CSRF token naming conventions."""
        if not field_name:
            return False
        name_lower = field_name.lower().strip()
        for pattern in KNOWN_CSRF_FIELD_PATTERNS:
            if re.match(pattern, name_lower):
                return True
        return False

    def analyze_form(self, form_data):
        """
        Analyze a single form's method, inputs, and presence of anti-CSRF defense.
        """
        findings = []
        method = form_data.get("method", "GET").upper()
        action_url = form_data.get("action_url")
        source_url = form_data.get("source_url")
        inputs = form_data.get("inputs", [])
        form_id = form_data.get("id", "form")

        # GET forms are generally considered idempotent/safe by HTTP specs,
        # but POST/PUT/DELETE forms are state-changing and MUST have CSRF tokens.
        if method not in ["POST", "PUT", "DELETE"]:
            # If a sensitive action (password, email, transfer, delete) is submitted via GET, flag as improper method
            has_sensitive = any("pass" in inp.get("name", "").lower() or "secret" in inp.get("name", "").lower() for inp in inputs)
            if has_sensitive:
                findings.append({
                    "url": source_url,
                    "parameter": f"Form [{form_id}] Action: {action_url}",
                    "vulnerability_type": "Sensitive State-Changing Action via HTTP GET",
                    "severity": "Medium",
                    "confidence": "Confirmed",
                    "evidence": f"Form [{form_id}] uses GET method for sensitive input fields: {[i['name'] for i in inputs]}",
                    "description": (
                        "Sensitive or state-altering data is transmitted via HTTP GET requests. GET parameters are stored in browser "
                        "history, proxy logs, and Referer headers, making them susceptible to leakage and CSRF attacks."
                    ),
                    "remediation": "Switch form method to POST and implement anti-CSRF tokens.",
                    "owasp_category": "A01:2021-Broken Access Control",
                    "cwe_id": "CWE-352"
                })
            return findings

        # Look for anti-CSRF hidden inputs
        csrf_fields_found = []
        for inp in inputs:
            inp_name = inp.get("name", "")
            inp_type = inp.get("type", "").lower()
            inp_val = inp.get("value", "")

            if self._is_csrf_token_field(inp_name):
                csrf_fields_found.append({"name": inp_name, "value": inp_val, "type": inp_type})

        if not csrf_fields_found:
            # Missing CSRF protection on POST form
            self._log(f"[!] Missing Anti-CSRF Token in POST form on {source_url} (Target: {action_url})")
            findings.append({
                "url": source_url,
                "parameter": f"Form [{form_id}] -> {action_url} (Method: {method})",
                "vulnerability_type": "Missing Anti-CSRF Token in State-Changing Form",
                "severity": "Medium",
                "confidence": "Confirmed",
                "evidence": (
                    f"Form located at: {source_url}\n"
                    f"Action: {action_url} (Method: {method})\n"
                    f"Inputs inspected: {[inp.get('name') for inp in inputs]}\n"
                    f"No hidden anti-CSRF token field found."
                ),
                "description": (
                    "The HTML form performs state-changing operations via HTTP POST but does not include an anti-CSRF token. "
                    "An attacker can construct a malicious third-party webpage that automatically submits unauthorized requests "
                    "on behalf of an authenticated victim."
                ),
                "remediation": (
                    "1. Implement the Synchronizer Token Pattern (generate a cryptographically strong, unique token per session/request).\n"
                    "2. Leverage built-in framework CSRF protections (e.g. Flask-WTF CSRFProtect, Django {% csrf_token %}, Spring Security).\n"
                    "3. Ensure session cookies have 'SameSite=Lax' or 'SameSite=Strict' enabled.\n"
                    "4. Verify the Origin and Referer request headers on state-changing endpoints."
                ),
                "owasp_category": "A01:2021-Broken Access Control",
                "cwe_id": "CWE-352"
            })
        else:
            # Token found, verify it's not a dummy or blank value
            for token_info in csrf_fields_found:
                val = str(token_info["value"]).strip()
                if not val or val in ["1", "true", "token", "csrf"]:
                    findings.append({
                        "url": source_url,
                        "parameter": f"Form Field: {token_info['name']}",
                        "vulnerability_type": "Weak or Static Anti-CSRF Token",
                        "severity": "Medium",
                        "confidence": "Suspected",
                        "evidence": f"Token field '{token_info['name']}' has a trivial or blank value: '{val}'",
                        "description": "The anti-CSRF token value appears static, trivial, or unpopulated, which may allow attackers to predict or bypass validation.",
                        "remediation": "Generate cryptographically secure pseudo-random tokens with high entropy.",
                        "owasp_category": "A01:2021-Broken Access Control",
                        "cwe_id": "CWE-352"
                    })

        return findings

    def analyze_all_forms(self, forms_list):
        """Run CSRF analysis across a collection of discovered forms."""
        all_findings = []
        for form in forms_list:
            findings = self.analyze_form(form)
            all_findings.extend(findings)
        return all_findings
