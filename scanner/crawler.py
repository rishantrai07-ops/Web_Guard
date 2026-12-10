"""
WebGuard Web Crawler Module
Discovers internal endpoints, query parameters, and HTML forms with strict same-domain enforcement,
rate limiting, depth limits, and comprehensive form input extraction.
"""

import time
import logging
from urllib.parse import urlparse, urljoin, urldefrag
import requests
from bs4 import BeautifulSoup

logger = logging.getLogger("WebGuard.Crawler")


class WebCrawler:
    """
    Robust internal-domain web crawler for WebGuard vulnerability assessment.
    """

    def __init__(self, target_url, max_pages=20, max_depth=3, delay=0.5, timeout=7, log_callback=None):
        self.target_url = self._normalize_url(target_url)
        parsed = urlparse(self.target_url)
        self.base_domain = parsed.netloc.lower()
        self.base_scheme = parsed.scheme.lower()
        self.max_pages = max_pages
        self.max_depth = max_depth
        self.delay = delay
        self.timeout = timeout
        self.log_callback = log_callback or (lambda msg: None)

        # Internal collections
        self.visited_urls = set()
        self.discovered_urls = []
        self.discovered_forms = []
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "WebGuard-Security-Auditor/1.0 (+https://owasp.org; Authorized-Assessment)",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
        })

    def _normalize_url(self, url):
        """Clean and normalize URL: add default scheme if missing, strip fragments."""
        if not url.startswith("http://") and not url.startswith("https://"):
            url = "http://" + url
        clean, _ = urldefrag(url)
        return clean.strip()

    def _is_same_domain(self, url):
        """Strict domain boundary check to guarantee no third-party scanning."""
        try:
            parsed = urlparse(url)
            netloc = parsed.netloc.lower()
            return netloc == self.base_domain or netloc.endswith("." + self.base_domain)
        except Exception:
            return False

    def _is_crawlable_mime(self, response):
        """Check if response is HTML or text-based."""
        content_type = response.headers.get("Content-Type", "").lower()
        return "text/html" in content_type or "application/xhtml" in content_type

    def _log(self, message):
        logger.info(message)
        self.log_callback(message)

    def extract_forms(self, page_url, html_content):
        """Parse HTML to identify all form elements, actions, methods, and inputs."""
        forms_found = []
        try:
            soup = BeautifulSoup(html_content, "html.parser")
            form_elements = soup.find_all("form")

            for idx, form in enumerate(form_elements):
                action = form.get("action", "")
                method = form.get("method", "GET").upper()
                full_action_url = urljoin(page_url, action) if action else page_url

                inputs = []
                for inp in form.find_all(["input", "textarea", "select"]):
                    inp_name = inp.get("name")
                    if not inp_name:
                        continue
                    inp_type = inp.get("type", "text").lower()
                    inp_value = inp.get("value", "")
                    inputs.append({
                        "name": inp_name,
                        "type": inp_type,
                        "value": inp_value
                    })

                # Flag administrative / logout / recursive actions to avoid destructive submissions
                action_lower = full_action_url.lower()
                skip_fuzzing = any(kw in action_lower for kw in ["logout", "signout", "log-out", "sign-out", "delete", "destroy", "/scan/new", "scan/new"])

                form_data = {
                    "source_url": page_url,
                    "action_url": full_action_url,
                    "method": method,
                    "inputs": inputs,
                    "has_csrf_token": False,
                    "skip_fuzzing": skip_fuzzing,
                    "id": form.get("id", f"form_{idx}")
                }
                forms_found.append(form_data)
        except Exception as e:
            self._log(f"Error parsing forms on {page_url}: {str(e)}")

        return forms_found

    def crawl(self):
        """
        Execute breadth-first traversal up to max_depth and max_pages.
        Returns a dict of crawled URLs, discovered forms, and metadata.
        """
        self._log(f"Starting crawl for domain: {self.base_domain} (Max Pages: {self.max_pages}, Max Depth: {self.max_depth})")
        
        # Queue format: (url, depth)
        queue = [(self.target_url, 0)]
        self.visited_urls.add(self.target_url)

        crawl_results = {
            "target": self.target_url,
            "domain": self.base_domain,
            "urls": [],
            "forms": [],
            "status_codes": {}
        }

        while queue and len(self.discovered_urls) < self.max_pages:
            current_url, depth = queue.pop(0)

            self._log(f"Crawling [{len(self.discovered_urls) + 1}/{self.max_pages}] (Depth {depth}): {current_url}")
            
            try:
                # Rate limiting delay
                if self.delay > 0:
                    time.sleep(self.delay)

                response = self.session.get(
                    current_url,
                    timeout=self.timeout,
                    allow_redirects=True,
                    verify=False
                )
                
                status_code = response.status_code
                crawl_results["status_codes"][current_url] = status_code

                # Store successful page
                self.discovered_urls.append(current_url)
                crawl_results["urls"].append(current_url)

                if self._is_crawlable_mime(response):
                    # Extract forms
                    page_forms = self.extract_forms(current_url, response.text)
                    self.discovered_forms.extend(page_forms)

                    # If not at max depth, discover new internal links
                    if depth < self.max_depth:
                        soup = BeautifulSoup(response.text, "html.parser")
                        for tag in soup.find_all("a", href=True):
                            raw_href = tag.get("href", "").strip()
                            if not raw_href or raw_href.startswith("mailto:") or raw_href.startswith("javascript:") or raw_href.startswith("tel:"):
                                continue

                            resolved_url = self._normalize_url(urljoin(current_url, raw_href))
                            
                            # Enforce domain boundary and avoid revisits
                            if self._is_same_domain(resolved_url) and resolved_url not in self.visited_urls:
                                self.visited_urls.add(resolved_url)
                                queue.append((resolved_url, depth + 1))

            except requests.exceptions.Timeout:
                self._log(f"Timeout occurred while requesting: {current_url}")
                crawl_results["status_codes"][current_url] = "Timeout"
            except requests.exceptions.RequestException as e:
                self._log(f"Request failed for {current_url}: {str(e)}")
                crawl_results["status_codes"][current_url] = "Error"
            except Exception as e:
                self._log(f"Unexpected error crawling {current_url}: {str(e)}")

        crawl_results["forms"] = self.discovered_forms
        self._log(f"Crawl completed. Discovered {len(self.discovered_urls)} internal pages and {len(self.discovered_forms)} HTML forms.")
        return crawl_results
