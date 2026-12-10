"""
WebGuard HTTP Security Header Analyzer Module
Inspects web server response headers for critical defensive headers and information leakage:
CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy,
Server, and X-Powered-By.
"""

import logging
import requests

logger = logging.getLogger("WebGuard.Headers")


class HeaderAnalyzer:
    """
    Evaluates HTTP response headers against OWASP Secure Headers best practices.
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

    def analyze(self, target_url):
        """
        Fetch headers from target URL and perform comprehensive security audit.
        """
        findings = []
        self._log(f"Analyzing HTTP security headers on: {target_url}")

        try:
            response = self.session.get(target_url, timeout=self.timeout, allow_redirects=True, verify=False)
            headers = {k.lower(): v for k, v in response.headers.items()}
        except Exception as e:
            self._log(f"Failed to fetch headers from {target_url}: {str(e)}")
            return findings

        # 1. Content-Security-Policy (CSP)
        csp = headers.get("content-security-policy")
        if not csp:
            findings.append({
                "url": target_url,
                "parameter": "Header: Content-Security-Policy",
                "vulnerability_type": "Missing Content-Security-Policy (CSP)",
                "severity": "Medium",
                "confidence": "Confirmed",
                "evidence": "Response does not include a 'Content-Security-Policy' header.",
                "description": (
                    "Content Security Policy (CSP) is an effective defense-in-depth standard that restricts "
                    "the resources (scripts, images, stylesheets, objects) that browsers are permitted to load "
                    "for a given page, substantially mitigating Cross-Site Scripting (XSS) and data injection attacks."
                ),
                "remediation": (
                    "Define and send a robust Content-Security-Policy header. Example:\n"
                    "Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-...'; object-src 'none'; base-uri 'self'; frame-ancestors 'none';"
                ),
                "owasp_category": "A05:2021-Security Misconfiguration",
                "cwe_id": "CWE-1021"
            })
        else:
            # Check for weak directives
            weak_indicators = []
            if "'unsafe-inline'" in csp:
                weak_indicators.append("'unsafe-inline' (allows inline script execution)")
            if "'unsafe-eval'" in csp:
                weak_indicators.append("'unsafe-eval' (allows eval() dynamic code execution)")
            if "*" in csp:
                weak_indicators.append("wildcard '*' source origin")

            if weak_indicators:
                findings.append({
                    "url": target_url,
                    "parameter": "Header: Content-Security-Policy",
                    "vulnerability_type": "Weak Content-Security-Policy Directive",
                    "severity": "Low",
                    "confidence": "Confirmed",
                    "evidence": f"CSP Header: {csp[:160]}...\nWeak Directives: {', '.join(weak_indicators)}",
                    "description": (
                        "The Content-Security-Policy header contains overly permissive keywords that degrade protection "
                        "against XSS attacks."
                    ),
                    "remediation": (
                        "Remove 'unsafe-inline' and 'unsafe-eval' directives. Use cryptographic nonces or hashes for inline scripts, "
                        "and eliminate wildcard source origins."
                    ),
                    "owasp_category": "A05:2021-Security Misconfiguration",
                    "cwe_id": "CWE-1021"
                })

        # 2. Strict-Transport-Security (HSTS)
        is_https = target_url.lower().startswith("https://")
        hsts = headers.get("strict-transport-security")
        if is_https:
            if not hsts:
                findings.append({
                    "url": target_url,
                    "parameter": "Header: Strict-Transport-Security",
                    "vulnerability_type": "Missing HTTP Strict Transport Security (HSTS)",
                    "severity": "Medium",
                    "confidence": "Confirmed",
                    "evidence": "HTTPS response does not include a 'Strict-Transport-Security' header.",
                    "description": (
                        "HTTP Strict Transport Security (HSTS) instructs compliant web browsers to strictly communicate "
                        "over HTTPS only, protecting users against SSL-stripping and man-in-the-middle (MitM) downgrade attacks."
                    ),
                    "remediation": (
                        "Implement HSTS on your web server with a minimum duration of one year and subdomain inclusion:\n"
                        "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"
                    ),
                    "owasp_category": "A05:2021-Security Misconfiguration",
                    "cwe_id": "CWE-319"
                })
        else:
            findings.append({
                "url": target_url,
                "parameter": "Transport: HTTP Insecure Scheme",
                "vulnerability_type": "Cleartext HTTP Communication",
                "severity": "Medium",
                "confidence": "Confirmed",
                "evidence": f"Target was requested over unencrypted HTTP: {target_url}",
                "description": (
                    "The application is accessible over unencrypted HTTP without automatic redirection to HTTPS, "
                    "allowing network eavesdroppers to intercept session tokens and sensitive data in transit."
                ),
                "remediation": "Redirect all plain HTTP requests to HTTPS (port 443) with an HTTP 301 Permanent Redirect.",
                "owasp_category": "A02:2021-Cryptographic Failures",
                "cwe_id": "CWE-319"
            })

        # 3. X-Frame-Options
        xfo = headers.get("x-frame-options")
        if not xfo and (not csp or "frame-ancestors" not in csp):
            findings.append({
                "url": target_url,
                "parameter": "Header: X-Frame-Options",
                "vulnerability_type": "Missing Anti-Clickjacking Header (X-Frame-Options)",
                "severity": "Medium",
                "confidence": "Confirmed",
                "evidence": "Neither 'X-Frame-Options' nor CSP 'frame-ancestors' header is present in the response.",
                "description": (
                    "The page lacks clickjacking protection headers, allowing malicious sites to embed this page in a "
                    "hidden iframe and trick authenticated users into performing unintended sensitive actions."
                ),
                "remediation": (
                    "Configure the web server to send:\n"
                    "X-Frame-Options: DENY\n"
                    "or\n"
                    "Content-Security-Policy: frame-ancestors 'none';"
                ),
                "owasp_category": "A05:2021-Security Misconfiguration",
                "cwe_id": "CWE-1021"
            })
        elif xfo and xfo.upper() not in ["DENY", "SAMEORIGIN"]:
            findings.append({
                "url": target_url,
                "parameter": "Header: X-Frame-Options",
                "vulnerability_type": "Permissive or Deprecated X-Frame-Options Value",
                "severity": "Low",
                "confidence": "Confirmed",
                "evidence": f"X-Frame-Options value: {xfo}",
                "description": "X-Frame-Options value is neither 'DENY' nor 'SAMEORIGIN'.",
                "remediation": "Set X-Frame-Options to 'DENY' or 'SAMEORIGIN'.",
                "owasp_category": "A05:2021-Security Misconfiguration",
                "cwe_id": "CWE-1021"
            })

        # 4. X-Content-Type-Options
        xcto = headers.get("x-content-type-options")
        if not xcto or "nosniff" not in xcto.lower():
            findings.append({
                "url": target_url,
                "parameter": "Header: X-Content-Type-Options",
                "vulnerability_type": "Missing X-Content-Type-Options Header",
                "severity": "Low",
                "confidence": "Confirmed",
                "evidence": f"X-Content-Type-Options is missing or value is '{xcto}'. Expected: 'nosniff'.",
                "description": (
                    "The 'X-Content-Type-Options: nosniff' header prevents browsers from MIME-sniffing a response away "
                    "from the declared content-type, blocking attacks where user-uploaded files are executed as scripts."
                ),
                "remediation": "Configure web server to return: X-Content-Type-Options: nosniff",
                "owasp_category": "A05:2021-Security Misconfiguration",
                "cwe_id": "CWE-16"
            })

        # 5. Referrer-Policy
        ref_policy = headers.get("referrer-policy")
        insecure_policies = ["unsafe-url", "no-referrer-when-downgrade"]
        if not ref_policy:
            findings.append({
                "url": target_url,
                "parameter": "Header: Referrer-Policy",
                "vulnerability_type": "Missing Referrer-Policy Header",
                "severity": "Low",
                "confidence": "Confirmed",
                "evidence": "Response does not include a 'Referrer-Policy' header.",
                "description": (
                    "Without an explicit Referrer-Policy header, browsers may leak sensitive query parameters or internal URL "
                    "paths to third-party domains via the Referer request header."
                ),
                "remediation": "Set: Referrer-Policy: strict-origin-when-cross-origin (or no-referrer)",
                "owasp_category": "A05:2021-Security Misconfiguration",
                "cwe_id": "CWE-200"
            })
        elif any(p in ref_policy.lower() for p in insecure_policies):
            findings.append({
                "url": target_url,
                "parameter": "Header: Referrer-Policy",
                "vulnerability_type": "Insecure Referrer-Policy Configuration",
                "severity": "Low",
                "confidence": "Confirmed",
                "evidence": f"Referrer-Policy value: {ref_policy}",
                "description": "The configured Referrer-Policy may disclose full URL query paths to external origins.",
                "remediation": "Update to: Referrer-Policy: strict-origin-when-cross-origin",
                "owasp_category": "A05:2021-Security Misconfiguration",
                "cwe_id": "CWE-200"
            })

        # 6. Permissions-Policy
        perm_policy = headers.get("permissions-policy") or headers.get("feature-policy")
        if not perm_policy:
            findings.append({
                "url": target_url,
                "parameter": "Header: Permissions-Policy",
                "vulnerability_type": "Missing Permissions-Policy Header",
                "severity": "Info",
                "confidence": "Confirmed",
                "evidence": "Response does not include a 'Permissions-Policy' header.",
                "description": (
                    "The Permissions-Policy header allows site owners to selectively restrict browser features and APIs "
                    "(e.g., geolocation, camera, microphone, payment) from being used by the page or embedded iframes."
                ),
                "remediation": "Add Permissions-Policy: geolocation=(), camera=(), microphone=()",
                "owasp_category": "A05:2021-Security Misconfiguration",
                "cwe_id": "CWE-16"
            })

        # 7. Technology Information Disclosure (Server, X-Powered-By)
        server_val = headers.get("server")
        if server_val and any(char.isdigit() for char in server_val):
            findings.append({
                "url": target_url,
                "parameter": "Header: Server",
                "vulnerability_type": "Server Version Information Disclosure",
                "severity": "Low",
                "confidence": "Confirmed",
                "evidence": f"Server header reveals exact software version: {server_val}",
                "description": (
                    "Disclosing specific web server software names and versions simplifies reconnaissance for attackers "
                    "searching for known CVEs affecting specific server builds."
                ),
                "remediation": "Suppress detailed banner versions in your web server configuration (e.g. ServerTokens Prod in Apache, server_tokens off in Nginx).",
                "owasp_category": "A05:2021-Security Misconfiguration",
                "cwe_id": "CWE-200"
            })

        x_powered = headers.get("x-powered-by")
        if x_powered:
            findings.append({
                "url": target_url,
                "parameter": "Header: X-Powered-By",
                "vulnerability_type": "Technology Fingerprint Disclosure (X-Powered-By)",
                "severity": "Low",
                "confidence": "Confirmed",
                "evidence": f"X-Powered-By header: {x_powered}",
                "description": "The X-Powered-By header advertises the underlying framework/runtime, assisting targeted attacker exploits.",
                "remediation": "Disable the X-Powered-By header in application or web server settings (e.g., app.disable('x-powered-by') in Express, expose_php = Off in php.ini).",
                "owasp_category": "A05:2021-Security Misconfiguration",
                "cwe_id": "CWE-200"
            })

        return findings
