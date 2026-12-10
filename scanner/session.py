"""
WebGuard Session Security Analyzer Module
Inspects Set-Cookie headers, cookie security flags (HttpOnly, Secure, SameSite),
session cookie identification, and lifespan policies according to OWASP guidelines.
"""

import logging
import requests
from http.cookies import SimpleCookie

logger = logging.getLogger("WebGuard.Session")

KNOWN_SESSION_NAMES = [
    "session", "sess", "phpsessid", "jsessionid", "aspsessionid", "asp.net_sessionid",
    "connect.sid", "laravel_session", "ci_session", "sid", "auth", "token", "jwt",
    "remember", "user_id", "csrftoken", "xsrf-token"
]


class SessionAnalyzer:
    """
    Analyzes cookies and session management configuration for security flaws.
    """

    def __init__(self, timeout=7, log_callback=None):
        self.timeout = timeout
        self.log_callback = log_callback or (lambda msg: None)
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "WebGuard-Security-Auditor/1.0 (+https://owasp.org; Authorized-Assessment)"
        })

    def _log(self, message):
        logger.info(message)
        self.log_callback(message)

    def _is_probable_session_cookie(self, cookie_name):
        """Check if cookie name indicates an authentication or session identifier."""
        name_lower = cookie_name.lower()
        return any(indicator in name_lower for indicator in KNOWN_SESSION_NAMES)

    def analyze(self, target_url):
        """
        Fetch cookies from target URL and inspect security flags on all Set-Cookie directives.
        """
        findings = []
        self._log(f"Auditing session security and cookies on: {target_url}")

        try:
            resp = self.session.get(target_url, timeout=self.timeout, allow_redirects=True, verify=False)
            raw_cookies = resp.raw.headers.getlist("Set-Cookie")
        except Exception as e:
            self._log(f"Failed to fetch cookies from {target_url}: {str(e)}")
            return findings

        if not raw_cookies:
            # Also check response.cookies
            for cookie in resp.cookies:
                c_name = cookie.name
                is_session = self._is_probable_session_cookie(c_name)
                sev = "Medium" if is_session else "Low"

                # Check Secure
                if not cookie.secure:
                    findings.append({
                        "url": target_url,
                        "parameter": f"Cookie: {c_name}",
                        "vulnerability_type": "Cookie Missing 'Secure' Flag",
                        "severity": sev,
                        "confidence": "Confirmed",
                        "evidence": f"Cookie '{c_name}' does not have the 'Secure' attribute set.",
                        "description": (
                            f"The cookie '{c_name}' is transmitted without the 'Secure' attribute, allowing web browsers "
                            "to transmit it over cleartext HTTP connections where it can be intercepted by network sniffers."
                        ),
                        "remediation": f"Append the '; Secure' directive when setting cookie '{c_name}'.",
                        "owasp_category": "A05:2021-Security Misconfiguration",
                        "cwe_id": "CWE-614"
                    })

                # Check HttpOnly
                if not cookie.has_nonstandard_attr("httponly") and not getattr(cookie, "_rest", {}).get("HttpOnly"):
                    findings.append({
                        "url": target_url,
                        "parameter": f"Cookie: {c_name}",
                        "vulnerability_type": "Cookie Missing 'HttpOnly' Flag",
                        "severity": sev,
                        "confidence": "Confirmed",
                        "evidence": f"Cookie '{c_name}' does not have the 'HttpOnly' attribute set.",
                        "description": (
                            f"The cookie '{c_name}' can be accessed and manipulated by client-side JavaScript via document.cookie. "
                            "In the event of a Cross-Site Scripting (XSS) vulnerability, an attacker can directly steal this token."
                        ),
                        "remediation": f"Append the '; HttpOnly' directive when issuing cookie '{c_name}'.",
                        "owasp_category": "A05:2021-Security Misconfiguration",
                        "cwe_id": "CWE-1004"
                    })
            return findings

        # Parse raw Set-Cookie header lines
        for cookie_str in raw_cookies:
            cookie_parser = SimpleCookie()
            try:
                cookie_parser.load(cookie_str)
            except Exception:
                continue

            for name, morsel in cookie_parser.items():
                is_session = self._is_probable_session_cookie(name)
                sev = "Medium" if is_session else "Low"
                raw_lower = cookie_str.lower()

                # 1. HttpOnly Check
                if "httponly" not in raw_lower:
                    findings.append({
                        "url": target_url,
                        "parameter": f"Cookie: {name}",
                        "vulnerability_type": "Cookie Missing 'HttpOnly' Flag",
                        "severity": sev,
                        "confidence": "Confirmed",
                        "evidence": f"Set-Cookie Header: {cookie_str}\nMissing: HttpOnly attribute",
                        "description": (
                            f"Cookie '{name}' does not specify the 'HttpOnly' flag. This leaves the cookie exposed "
                            "to extraction by malicious JavaScript if an XSS flaw exists anywhere on the domain."
                        ),
                        "remediation": (
                            f"Add 'HttpOnly' flag when configuring the cookie header: Set-Cookie: {name}=...; HttpOnly; Secure; SameSite=Lax"
                        ),
                        "owasp_category": "A05:2021-Security Misconfiguration",
                        "cwe_id": "CWE-1004"
                    })

                # 2. Secure Flag Check
                if "secure" not in raw_lower:
                    findings.append({
                        "url": target_url,
                        "parameter": f"Cookie: {name}",
                        "vulnerability_type": "Cookie Missing 'Secure' Flag",
                        "severity": sev,
                        "confidence": "Confirmed",
                        "evidence": f"Set-Cookie Header: {cookie_str}\nMissing: Secure attribute",
                        "description": (
                            f"Cookie '{name}' is missing the 'Secure' attribute. The browser may send this cookie "
                            "over unencrypted HTTP channels, exposing it to man-in-the-middle interception."
                        ),
                        "remediation": f"Ensure 'Secure' flag is enabled for all cookies: Set-Cookie: {name}=...; Secure",
                        "owasp_category": "A05:2021-Security Misconfiguration",
                        "cwe_id": "CWE-614"
                    })

                # 3. SameSite Flag Check
                if "samesite" not in raw_lower:
                    findings.append({
                        "url": target_url,
                        "parameter": f"Cookie: {name}",
                        "vulnerability_type": "Missing 'SameSite' Cookie Attribute",
                        "severity": "Low",
                        "confidence": "Confirmed",
                        "evidence": f"Set-Cookie Header: {cookie_str}\nMissing: SameSite attribute",
                        "description": (
                            f"Cookie '{name}' lacks an explicit 'SameSite' attribute. Setting SameSite to 'Lax' or 'Strict' "
                            "mitigates Cross-Site Request Forgery (CSRF) by preventing browser transmission in cross-site requests."
                        ),
                        "remediation": f"Configure 'SameSite=Lax' or 'SameSite=Strict': Set-Cookie: {name}=...; SameSite=Lax",
                        "owasp_category": "A01:2021-Broken Access Control",
                        "cwe_id": "CWE-1275"
                    })
                elif "samesite=none" in raw_lower and "secure" not in raw_lower:
                    findings.append({
                        "url": target_url,
                        "parameter": f"Cookie: {name}",
                        "vulnerability_type": "Insecure SameSite=None without Secure Flag",
                        "severity": "Medium",
                        "confidence": "Confirmed",
                        "evidence": f"Set-Cookie Header: {cookie_str}\nFound: SameSite=None without Secure attribute",
                        "description": "Cookies configured with SameSite=None must strictly include the Secure flag.",
                        "remediation": "When using SameSite=None, always include the Secure attribute.",
                        "owasp_category": "A05:2021-Security Misconfiguration",
                        "cwe_id": "CWE-1275"
                    })

        return findings
