"""
WebGuard Reflected XSS Detection Module
Detects Cross-Site Scripting (XSS) using completely harmless, unique alphanumeric markers
and non-malicious special character probes. Uses Requests for HTTP reflection and Playwright
for browser-rendered DOM verification.
"""

import re
import copy
import uuid
import html
import time
import logging
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
import requests
from bs4 import BeautifulSoup

logger = logging.getLogger("WebGuard.XSS")


class XSSDetector:
    """
    Harmless Reflected XSS detector with dual HTTP reflection analysis and Playwright DOM evaluation.
    """

    def __init__(self, timeout=7, delay=0.3, enable_playwright=True, log_callback=None):
        self.timeout = timeout
        self.delay = delay
        self.enable_playwright = enable_playwright
        self.log_callback = log_callback or (lambda msg: None)
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "WebGuard-Security-Auditor/1.0 (+https://owasp.org; Authorized-Assessment)"
        })

    def _log(self, message):
        logger.info(message)
        self.log_callback(message)

    def _generate_marker(self):
        """Generate a unique inert alphanumeric canary token."""
        return f"wgxss_{uuid.uuid4().hex[:8]}"

    def _analyze_reflection_context(self, response_text, marker, raw_probe):
        """
        Analyze whether the marker and special characters were reflected verbatim
        and determine the HTML context (body, attribute, script tag, or encoded).
        """
        if marker not in response_text:
            return None

        # Check whether special characters < > " ' were reflected without HTML entity encoding
        has_raw_brackets = "<" in raw_probe and ("<" + marker) in response_text or (marker + ">") in response_text
        has_raw_quotes = ('"' in raw_probe and ('"' + marker) in response_text) or ("'" in raw_probe and ("'" + marker) in response_text)

        # Context analysis using BeautifulSoup
        try:
            soup = BeautifulSoup(response_text, "html.parser")
            
            # Check if custom tag was injected into DOM
            custom_tag = soup.find(f"wg_{marker}")
            if custom_tag:
                return {
                    "confidence": "Confirmed",
                    "context": "HTML Tag Injection (Body)",
                    "evidence": f"Custom harmless tag <wg_{marker}> rendered directly in HTML document.",
                    "severity": "High"
                }

            # Check inside attributes
            for tag in soup.find_all():
                for attr_name, attr_val in tag.attrs.items():
                    val_str = str(attr_val)
                    if marker in val_str:
                        if '"' in raw_probe and '"' in val_str:
                            return {
                                "confidence": "Confirmed",
                                "context": f"Unescaped Attribute Context (<{tag.name} {attr_name}>)",
                                "evidence": f"Marker reflected with unescaped quote in attribute: <{tag.name} {attr_name}=\"{val_str[:120]}\">",
                                "severity": "High"
                            }
                        return {
                            "confidence": "Suspected",
                            "context": f"Attribute Context (<{tag.name} {attr_name}>)",
                            "evidence": f"Marker reflected inside attribute: <{tag.name} {attr_name}=\"{val_str[:120]}\">",
                            "severity": "Medium"
                        }

            # Check inside script tags
            for script in soup.find_all("script"):
                script_content = script.string or ""
                if marker in script_content:
                    return {
                        "confidence": "Suspected",
                        "context": "Inline JavaScript Context (<script>)",
                        "evidence": f"Marker reflected inside script block: {script_content[:150].strip()}",
                        "severity": "High"
                    }

            # Check general text/body reflection
            if has_raw_brackets:
                return {
                    "confidence": "Confirmed",
                    "context": "Unencoded HTML Body Context",
                    "evidence": f"Harmless probe with brackets reflected unencoded: ...{marker}<test>...",
                    "severity": "High"
                }
            elif marker in response_text:
                # Reflection exists, check if encoded
                encoded_marker = html.escape(raw_probe)
                if encoded_marker in response_text:
                    # Safely encoded
                    return None
                return {
                    "confidence": "Suspected",
                    "context": "HTML Content Reflection",
                    "evidence": f"Canary marker '{marker}' reflected in response body.",
                    "severity": "Low"
                }

        except Exception as e:
            self._log(f"Error parsing reflection context: {str(e)}")

        return None

    def verify_with_playwright(self, test_url, marker):
        """
        Use Playwright headless browser to load the rendered DOM and verify
        if client-side DOM reflection or script context execution takes place.
        """
        if not self.enable_playwright:
            return None

        try:
            from playwright.sync_api import sync_playwright
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                context = browser.new_context(
                    user_agent="WebGuard-Security-Auditor/1.0 (Playwright-DOM-Verifier)"
                )
                page = context.new_page()
                
                # Navigate to the test URL
                page.goto(test_url, wait_until="load", timeout=self.timeout * 1000)
                
                # Check rendered DOM content
                content = page.content()
                browser.close()

                if marker in content:
                    return f"Verified in Headless Chromium DOM: Marker '{marker}' present in rendered page document."
        except Exception as e:
            self._log(f"Playwright DOM verification notice: {str(e)}")
            return None
        return None

    def test_url_parameters(self, url):
        """
        Test URL query parameters with harmless unique canary markers.
        """
        findings = []
        parsed = urlparse(url)
        params = parse_qs(parsed.query, keep_blank_values=True)

        if not params:
            return findings

        self._log(f"Testing URL parameters for Reflected XSS on: {url}")

        for param_name, param_values in params.items():
            orig_val = param_values[0] if param_values else ""
            marker = self._generate_marker()
            
            # Harmless test probes with inert non-executable tags
            probes = [
                {"probe": f"{marker}<wg_{marker}>", "desc": "Benign Custom Tag Probe"},
                {"probe": f"{marker}\"'>{marker}", "desc": "Quote and Bracket Breakout Probe"}
            ]

            for item in probes:
                probe_val = item["probe"]
                if self.delay > 0:
                    time.sleep(self.delay)

                test_params = copy.deepcopy(params)
                test_params[param_name] = [probe_val]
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
                    reflection = self._analyze_reflection_context(resp.text, marker, probe_val)

                    if reflection:
                        # Attempt Playwright browser-side DOM verification
                        browser_evidence = self.verify_with_playwright(test_url, marker)
                        combined_evidence = reflection["evidence"]
                        if browser_evidence:
                            combined_evidence += f"\n[Browser DOM Verification]: {browser_evidence}"

                        findings.append({
                            "url": url,
                            "parameter": param_name,
                            "vulnerability_type": "Reflected Cross-Site Scripting (XSS)",
                            "severity": reflection["severity"],
                            "confidence": reflection["confidence"],
                            "evidence": combined_evidence,
                            "description": (
                                f"Parameter '{param_name}' reflects user-supplied input without adequate contextual output encoding. "
                                f"Detected Context: {reflection['context']}. "
                                "An attacker could inject malicious scripts that execute in the context of victim user sessions."
                            ),
                            "remediation": (
                                "1. Context-Aware Output Encoding: Use HTML entity encoding, attribute encoding, or JavaScript encoding "
                                "depending on where the variable is rendered (e.g. OWASP Java Encoder, DOMPurify, or Jinja2 autoescaping).\n"
                                "2. Implement a Content Security Policy (CSP) with strict script-src directives (e.g., nonce or hash-based).\n"
                                "3. Set the HttpOnly flag on sensitive session cookies to prevent theft via JavaScript.\n"
                                "4. Use safe framework primitives (e.g. React JSX, Angular interpolation) rather than dangerous innerHTML or raw injection."
                            ),
                            "owasp_category": "A03:2021-Injection",
                            "cwe_id": "CWE-79"
                        })
                        self._log(f"[!] {reflection['confidence'].upper()} XSS in parameter '{param_name}' on {url}")
                        break

                except requests.exceptions.RequestException as e:
                    self._log(f"Request error during XSS test on {url}: {str(e)}")

        return findings

    def test_form_inputs(self, form_data):
        """
        Test HTML form inputs with harmless unique canary markers.
        """
        findings = []
        action_url = form_data.get("action_url")
        method = form_data.get("method", "POST").upper()
        inputs = form_data.get("inputs", [])

        if not inputs or not action_url:
            return findings

        self._log(f"Testing Form inputs ({method}) for Reflected XSS on: {action_url}")

        base_data = {}
        for inp in inputs:
            name = inp.get("name")
            val = inp.get("value", "")
            if not val:
                val = "testuser" if "user" in name.lower() else "hello"
            base_data[name] = val

        for target_inp in inputs:
            param_name = target_inp.get("name")
            marker = self._generate_marker()
            probe_val = f"{marker}<wg_{marker}>"

            if self.delay > 0:
                time.sleep(self.delay)

            test_data = copy.deepcopy(base_data)
            test_data[param_name] = probe_val

            try:
                if method == "POST":
                    resp = self.session.post(action_url, data=test_data, timeout=self.timeout, verify=False)
                else:
                    resp = self.session.get(action_url, params=test_data, timeout=self.timeout, verify=False)

                reflection = self._analyze_reflection_context(resp.text, marker, probe_val)

                if reflection:
                    findings.append({
                        "url": action_url,
                        "parameter": f"Form Field: {param_name} ({method})",
                        "vulnerability_type": "Reflected Cross-Site Scripting (XSS)",
                        "severity": reflection["severity"],
                        "confidence": reflection["confidence"],
                        "evidence": f"Form Method: {method}\nField: {param_name}\n" + reflection["evidence"],
                        "description": (
                            f"Form input '{param_name}' submitted to '{action_url}' reflects input unencoded in the response. "
                            f"Detected Context: {reflection['context']}."
                        ),
                        "remediation": (
                            "1. Context-aware output encoding on all reflected form data.\n"
                            "2. Implement a strict Content-Security-Policy (CSP).\n"
                            "3. Validate and sanitize user input against an allowlist on the server side."
                        ),
                        "owasp_category": "A03:2021-Injection",
                        "cwe_id": "CWE-79"
                    })
                    self._log(f"[!] {reflection['confidence'].upper()} XSS in form field '{param_name}' on {action_url}")
                    break

            except requests.exceptions.RequestException as e:
                self._log(f"Request error during form XSS test on {action_url}: {str(e)}")

        return findings
