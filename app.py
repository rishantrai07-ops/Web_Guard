"""
WebGuard - Web Application Vulnerability Assessment Tool
Flask Application Core Server
"""

import os
import re
from urllib.parse import urlparse
from flask import (
    Flask, render_template, request, redirect, url_for,
    jsonify, flash, send_file, abort
)
from database.db import (
    init_db,
    create_scan,
    get_scan,
    get_all_scans,
    get_findings_for_scan,
    get_dashboard_summary,
    delete_scan
)
from scanner.engine import start_async_scan
from reports.generator import ReportGenerator

app = Flask(__name__)
app.secret_key = os.urandom(24)

# Initialize database schema on startup
with app.app_context():
    init_db()


def validate_target_url(url_str):
    """Ensure URL is well-formed with valid scheme and domain."""
    if not url_str:
        return False, "Target URL is required."
    url_str = url_str.strip()
    if not url_str.startswith("http://") and not url_str.startswith("https://"):
        url_str = "http://" + url_str
    
    parsed = urlparse(url_str)
    if not parsed.netloc:
        return False, "Invalid target URL. Please provide a valid hostname (e.g., http://localhost:5000 or https://example.com)."
    
    return True, url_str


# -------------------------------------------------------------
# Main Navigation & Dashboard Routes
# -------------------------------------------------------------
@app.route("/")
def dashboard():
    """Main cybersecurity operations dashboard."""
    summary = get_dashboard_summary()
    return render_template("dashboard.html", summary=summary)


@app.route("/scan/new", methods=["GET", "POST"])
def new_scan():
    """Configure and trigger a new vulnerability scan."""
    if request.method == "POST":
        raw_url = request.form.get("target_url", "").strip()
        auth_confirmed = request.form.get("auth_confirmed")

        if not auth_confirmed:
            flash("You must explicitly confirm authorization to assess the target website.", "danger")
            return render_template("scan.html", target_url=raw_url)

        is_valid, validated_url_or_err = validate_target_url(raw_url)
        if not is_valid:
            flash(validated_url_or_err, "danger")
            return render_template("scan.html", target_url=raw_url)

        target_url = validated_url_or_err
        try:
            max_pages = int(request.form.get("max_pages", 15))
        except (ValueError, TypeError):
            max_pages = 15

        try:
            max_depth = int(request.form.get("max_depth", 2))
        except (ValueError, TypeError):
            max_depth = 2

        try:
            delay = float(request.form.get("delay", 0.3))
        except (ValueError, TypeError):
            delay = 0.3

        try:
            timeout = int(request.form.get("timeout", 7))
        except (ValueError, TypeError):
            timeout = 7
        enable_playwright = "enable_playwright" in request.form

        # Module toggles
        modules = {
            "headers": "mod_headers" in request.form,
            "session": "mod_session" in request.form,
            "csrf": "mod_csrf" in request.form,
            "sqli": "mod_sqli" in request.form,
            "xss": "mod_xss" in request.form
        }

        scan_options = {
            "max_pages": max_pages,
            "max_depth": max_depth,
            "delay": delay,
            "timeout": timeout,
            "enable_playwright": enable_playwright,
            "modules": modules
        }

        scan_id = create_scan(target_url=target_url, scan_type="Full Assessment", scan_options=scan_options)
        start_async_scan(scan_id=scan_id, target_url=target_url, options=scan_options)

        flash(f"Scan #{scan_id} launched successfully for {target_url}.", "success")
        return redirect(url_for("view_scan", scan_id=scan_id))

    return render_template("scan.html")


@app.route("/scan/<int:scan_id>")
def view_scan(scan_id):
    """View scan monitoring console, real-time log feed, and discovered vulnerabilities."""
    scan = get_scan(scan_id)
    if not scan:
        flash("Scan record not found.", "warning")
        return redirect(url_for("dashboard"))

    findings = get_findings_for_scan(scan_id)
    return render_template("results.html", scan=scan, findings=findings)


@app.route("/history")
def history():
    """List of all historical vulnerability assessment scans."""
    scans = get_all_scans(limit=100)
    return render_template("index.html", scans=scans)


@app.route("/scan/<int:scan_id>/delete", methods=["POST"])
def remove_scan(scan_id):
    """Delete a scan record and its findings."""
    delete_scan(scan_id)
    flash(f"Scan #{scan_id} and associated findings have been deleted.", "info")
    return redirect(url_for("history"))


# -------------------------------------------------------------
# REST API Endpoints for Dynamic Dashboard & Polling
# -------------------------------------------------------------
@app.route("/api/scan/<int:scan_id>/status")
def api_scan_status(scan_id):
    """Return JSON status of an active or completed scan for live polling."""
    scan = get_scan(scan_id)
    if not scan:
        return jsonify({"error": "Scan not found"}), 404
    return jsonify(scan)


@app.route("/api/scan/<int:scan_id>/findings")
def api_scan_findings(scan_id):
    """Return list of findings for a specific scan."""
    findings = get_findings_for_scan(scan_id)
    return jsonify(findings)


# -------------------------------------------------------------
# PDF Report Generation & Download
# -------------------------------------------------------------
@app.route("/scan/<int:scan_id>/report")
def download_report(scan_id):
    """Generate and serve ReportLab PDF report."""
    scan = get_scan(scan_id)
    if not scan:
        abort(404, description="Scan not found.")

    findings = get_findings_for_scan(scan_id)
    generator = ReportGenerator(scan_data=scan, findings_data=findings)
    pdf_path = generator.generate()

    return send_file(
        pdf_path,
        as_attachment=True,
        download_name=f"WebGuard_Scan_Report_{scan_id}.pdf",
        mimetype="application/pdf"
    )


# -------------------------------------------------------------
# Built-in Safe Test Sandbox (For Local Demonstration)
# -------------------------------------------------------------
@app.route("/sandbox")
def sandbox_home():
    """A safe local target page designed to demonstrate WebGuard's scanner capabilities."""
    return render_template("sandbox.html")


@app.route("/sandbox/search")
def sandbox_search():
    """Search endpoint demonstrating reflected query parameter."""
    q = request.args.get("q", "")
    # Deliberately reflect without HTML escaping for benign testing demonstration
    return f"""
    <!DOCTYPE html>
    <html>
    <head><title>Search Results</title></head>
    <body style="background:#111;color:#eee;font-family:sans-serif;padding:2rem;">
        <h2>Search Results for: {q}</h2>
        <p>No results found for your query.</p>
        <p><a href="/sandbox" style="color:#0ea5e9;">Back to Sandbox</a></p>
    </body>
    </html>
    """


@app.route("/sandbox/profile")
def sandbox_profile():
    """Endpoint with query parameter id."""
    user_id = request.args.get("id", "1")
    # Simulate database error if quote is present
    if "'" in user_id or '"' in user_id:
        return "OperationalError: near \"'\": syntax error in SELECT * FROM users WHERE id=" + user_id, 500
    return f"<h3>User Profile #{user_id}</h3><p>User active.</p>"


@app.route("/sandbox/feedback", methods=["POST"])
def sandbox_feedback():
    """POST form without anti-CSRF token."""
    comment = request.form.get("comment", "")
    return f"<p>Feedback recorded: {comment}</p><a href='/sandbox'>Return</a>"


if __name__ == "__main__":
    print("=" * 60)
    print("WebGuard Vulnerability Assessment Platform")
    print("Dashboard: http://127.0.0.1:5000")
    print("Local Sandbox Test Target: http://127.0.0.1:5000/sandbox")
    print("=" * 60)
    app.run(host="0.0.0.0", port=5000, debug=True)
