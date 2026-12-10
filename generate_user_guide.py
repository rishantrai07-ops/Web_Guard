"""
WebGuard User Guide PDF Generator
Generates a comprehensive illustrated user manual using ReportLab.
"""

import os
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.units import inch
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak, KeepTogether, HRFlowable
)
from reportlab.pdfgen import canvas


OUTPUT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports", "WebGuard_User_Guide.pdf")


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# Two-pass canvas for Page X of Y numbering
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
class NumberedCanvas(canvas.Canvas):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_chrome(num_pages)
            super().showPage()
        super().save()

    def _draw_chrome(self, total):
        self.saveState()
        W, H = letter

        if self._pageNumber > 1:
            # Header bar
            self.setFillColor(colors.HexColor("#0F172A"))
            self.rect(0, H - 32, W, 32, fill=1, stroke=0)
            self.setFont("Helvetica-Bold", 8)
            self.setFillColor(colors.HexColor("#06B6D4"))
            self.drawString(40, H - 22, "WebGuard")
            self.setFillColor(colors.white)
            self.drawRightString(W - 40, H - 22, "Web Application Vulnerability Assessment Tool â€” User Guide")

        # Footer bar
        self.setFillColor(colors.HexColor("#0F172A"))
        self.rect(0, 0, W, 30, fill=1, stroke=0)
        self.setFont("Helvetica", 7.5)
        self.setFillColor(colors.HexColor("#64748B"))
        self.drawString(40, 10, "For Internal & Educational Use Only  â€¢  OWASP Top 10 Aligned")
        self.setFillColor(colors.HexColor("#94A3B8"))
        self.drawRightString(W - 40, 10, f"Page {self._pageNumber} of {total}")
        self.restoreState()


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# Style Definitions
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def make_styles():
    base = getSampleStyleSheet()

    cover_title = ParagraphStyle("CoverTitle", parent=base["Normal"],
        fontName="Helvetica-Bold", fontSize=38, leading=46,
        textColor=colors.white, spaceAfter=6, alignment=1)

    cover_sub = ParagraphStyle("CoverSub", parent=base["Normal"],
        fontName="Helvetica", fontSize=14, leading=20,
        textColor=colors.HexColor("#94A3B8"), spaceAfter=4, alignment=1)

    cover_tag = ParagraphStyle("CoverTag", parent=base["Normal"],
        fontName="Helvetica-Bold", fontSize=11, leading=16,
        textColor=colors.HexColor("#06B6D4"), alignment=1)

    h1 = ParagraphStyle("H1", parent=base["Normal"],
        fontName="Helvetica-Bold", fontSize=18, leading=24,
        textColor=colors.HexColor("#0F172A"), spaceBefore=18, spaceAfter=8)

    h2 = ParagraphStyle("H2", parent=base["Normal"],
        fontName="Helvetica-Bold", fontSize=13, leading=18,
        textColor=colors.HexColor("#0284C7"), spaceBefore=14, spaceAfter=6)

    body = ParagraphStyle("Body", parent=base["Normal"],
        fontName="Helvetica", fontSize=10, leading=15,
        textColor=colors.HexColor("#1E293B"), spaceAfter=6)

    bullet = ParagraphStyle("Bullet", parent=base["Normal"],
        fontName="Helvetica", fontSize=10, leading=15,
        textColor=colors.HexColor("#1E293B"), leftIndent=18,
        bulletIndent=6, spaceAfter=3)

    mono = ParagraphStyle("Mono", parent=base["Normal"],
        fontName="Courier", fontSize=9, leading=14,
        textColor=colors.HexColor("#0F172A"), spaceAfter=4)

    label = ParagraphStyle("Label", parent=base["Normal"],
        fontName="Helvetica-Bold", fontSize=9, leading=13,
        textColor=colors.HexColor("#1E293B"))

    note = ParagraphStyle("Note", parent=base["Normal"],
        fontName="Helvetica-Oblique", fontSize=9, leading=13,
        textColor=colors.HexColor("#475569"))

    return dict(cover_title=cover_title, cover_sub=cover_sub, cover_tag=cover_tag,
                h1=h1, h2=h2, body=body, bullet=bullet, mono=mono, label=label, note=note)


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# Helper builders
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def hr(color="#CBD5E1", thickness=1):
    return HRFlowable(width="100%", thickness=thickness,
                      color=colors.HexColor(color), spaceAfter=10)


def section_header(text, style):
    return [Paragraph(text, style), hr()]


def info_box(title, body_text, title_color="#0284C7", bg_color="#F0F9FF", border_color="#BAE6FD"):
    data = [[Paragraph(f"<b>{title}</b>",
                       ParagraphStyle("IB_T", fontName="Helvetica-Bold", fontSize=9,
                                      textColor=colors.HexColor(title_color))),
             Paragraph(body_text,
                       ParagraphStyle("IB_B", fontName="Helvetica", fontSize=9.5,
                                      leading=14, textColor=colors.HexColor("#1E293B")))]]
    t = Table(data, colWidths=[90, 400])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(bg_color)),
        ("BOX", (0, 0), (-1, -1), 1, colors.HexColor(border_color)),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    return t


def code_block(text, bg="#050811", fg="#38BDF8"):
    data = [[Paragraph(text.replace("\n", "<br/>"),
                       ParagraphStyle("Code", fontName="Courier", fontSize=8.5,
                                      leading=13, textColor=colors.HexColor(fg)))]]
    t = Table(data, colWidths=[510])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(bg)),
        ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#243247")),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("LEFTPADDING", (0, 0), (-1, -1), 12),
        ("RIGHTPADDING", (0, 0), (-1, -1), 12),
    ]))
    return t


def sev_badge_table(rows):
    """rows: list of (severity, color, description, (deduction, sla))"""
    data2 = [["Severity", "Description", "Health Score Deduction", "Remediation SLA"]]
    for sev, col, desc, sla_tuple in rows:
        deduction, sla = sla_tuple
        data2.append([
            Paragraph(f"<b>{sev}</b>", ParagraphStyle("SB2", fontName="Helvetica-Bold",
                      fontSize=9, textColor=colors.HexColor(col))),
            Paragraph(desc, ParagraphStyle("SD2", fontName="Helvetica", fontSize=9, textColor=colors.HexColor("#334155"))),
            Paragraph(deduction, ParagraphStyle("SS2", fontName="Helvetica", fontSize=9, textColor=colors.HexColor("#1E293B"))),
            Paragraph(sla, ParagraphStyle("SL2", fontName="Helvetica-Oblique", fontSize=9, textColor=colors.HexColor("#475569")))
        ])
    t = Table(data2, colWidths=[65, 185, 120, 140])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
        ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#CBD5E1")),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
        ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING", (0, 0), (-1, -1), 8), ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))
    return t


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# Page Builders
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def build_cover(elements, s):
    """Full dark cover page"""
    # Simulate a dark background block using a Table
    cover_content = [
        Paragraph("WebGuard", s["cover_title"]),
        Spacer(1, 6),
        Paragraph("Web Application Vulnerability Assessment Tool", s["cover_sub"]),
        Spacer(1, 20),
        HRFlowable(width="60%", thickness=2, color=colors.HexColor("#06B6D4"), spaceAfter=20),
        Paragraph("Comprehensive User Guide & Technical Reference", s["cover_tag"]),
        Spacer(1, 12),
        Paragraph("OWASP Top 10 Aligned  â€¢  Non-Destructive Testing  â€¢  Authorized Assessment Only",
                  ParagraphStyle("CT2", fontName="Helvetica", fontSize=9,
                                 textColor=colors.HexColor("#64748B"), alignment=1)),
        Spacer(1, 32),
        Paragraph("Modules Covered", ParagraphStyle("CML", fontName="Helvetica-Bold",
                  fontSize=11, textColor=colors.HexColor("#94A3B8"), alignment=1)),
        Spacer(1, 10),
    ]

    module_rows = [
        ["Web Crawler", "SQL Injection Detector", "Reflected XSS Detector"],
        ["HTTP Header Analyzer", "Session Security Auditor", "CSRF Protection Analyzer"],
        ["PDF Report Generator", "Cybersecurity Dashboard", "Built-in Test Sandbox"],
    ]
    mod_style = ParagraphStyle("ModCell", fontName="Helvetica-Bold", fontSize=9.5,
                                textColor=colors.HexColor("#06B6D4"), alignment=1)
    mod_data = [[Paragraph(c, mod_style) for c in row] for row in module_rows]
    mod_table = Table(mod_data, colWidths=[163, 163, 163])
    mod_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#0F172A")),
        ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#243247")),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#1E293B")),
        ("TOPPADDING", (0, 0), (-1, -1), 10), ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
    ]))
    cover_content.append(mod_table)

    big_table = Table([[cover_content]], colWidths=[510])
    big_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#080C14")),
        ("TOPPADDING", (0, 0), (-1, -1), 48),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 48),
        ("LEFTPADDING", (0, 0), (-1, -1), 30),
        ("RIGHTPADDING", (0, 0), (-1, -1), 30),
        ("BOX", (0, 0), (-1, -1), 3, colors.HexColor("#06B6D4")),
    ]))
    elements.append(big_table)
    elements.append(PageBreak())


def build_toc(elements, s):
    elements += section_header("Table of Contents", s["h1"])
    toc_items = [
        ("1", "What is WebGuard?", "Overview, Purpose & Architecture"),
        ("2", "Technology Stack", "Python, Flask, SQLite, Playwright, ReportLab"),
        ("3", "How It Works â€” Scan Pipeline", "Five-Phase Assessment Execution Flow"),
        ("4", "Core Scanning Modules", "Detailed explanation of all 6 security analyzers"),
        ("5", "The Cybersecurity Dashboard", "Metrics, Charts, and Live Console"),
        ("6", "Running a Scan â€” Step by Step", "Complete walkthrough from configuration to results"),
        ("7", "Understanding Scan Results", "Finding severities, confidence levels, evidence"),
        ("8", "Downloading the PDF Report", "Structure and contents of generated reports"),
        ("9", "Security Health Score", "How the 0â€“100 rating is calculated"),
        ("10", "Built-in Test Sandbox", "Local intentionally vulnerable target for demos"),
        ("11", "Windows Installation Guide", "venv setup, dependencies, and launch commands"),
        ("12", "Safety & Ethical Use Policy", "Authorization, safe testing, and constraints"),
    ]
    toc_style = ParagraphStyle("TOC", fontName="Helvetica", fontSize=10.5,
                                textColor=colors.HexColor("#1E293B"), leading=16)
    toc_num_style = ParagraphStyle("TOCNum", fontName="Helvetica-Bold", fontSize=10.5,
                                    textColor=colors.HexColor("#0284C7"), leading=16)
    toc_sub_style = ParagraphStyle("TOCSub", fontName="Helvetica-Oblique", fontSize=9,
                                    textColor=colors.HexColor("#64748B"), leading=12)

    for num, title, subtitle in toc_items:
        row = Table([
            [Paragraph(num, toc_num_style),
             [Paragraph(title, toc_style), Paragraph(subtitle, toc_sub_style)]]
        ], colWidths=[30, 480])
        row.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LINEBELOW", (0, 0), (-1, -1), 0.5, colors.HexColor("#F1F5F9")),
        ]))
        elements.append(row)
    elements.append(PageBreak())


def build_overview(elements, s):
    elements += section_header("1. What is WebGuard?", s["h1"])
    elements.append(Paragraph(
        "WebGuard is a <b>modular, Python-based Dynamic Application Security Testing (DAST) tool</b> "
        "designed for authorized web application vulnerability assessment. It combines automated crawling, "
        "safe injection probing, browser-level DOM verification, and professional PDF reporting into a "
        "single integrated web application with a modern dark cybersecurity dashboard.", s["body"]))
    elements.append(Spacer(1, 6))
    elements.append(Paragraph(
        "WebGuard is built around the <b>OWASP Top 10 (2021)</b> framework â€” the globally recognized "
        "standard for web application security risks. Every finding is mapped to an OWASP category and "
        "CWE identifier, and every remediation recommendation references established defensive standards.", s["body"]))
    elements.append(Spacer(1, 10))

    elements.append(Paragraph("Key Design Principles", s["h2"]))
    principles = [
        ("Non-Destructive Testing",
         "WebGuard uses only safe, inert probes. No DROP/DELETE SQL, no alert() payloads, no denial-of-service."),
        ("Explicit Authorization Required",
         "The platform enforces an authorization acknowledgment checkbox before any scan can be launched."),
        ("Strict Domain Boundary",
         "The crawler and all injection modules are hard-constrained to the target's registered hostname. No third-party scanning."),
        ("Confirmed vs. Suspected",
         "Every finding is explicitly labelled as Confirmed (direct evidence matched) or Suspected (behavioral anomaly detected)."),
        ("Complete Audit Trail",
         "All scans, findings, and console logs are persisted in SQLite so you can review historical assessments at any time."),
    ]
    for title, desc in principles:
        elements.append(info_box(title, desc))
        elements.append(Spacer(1, 5))
    elements.append(PageBreak())


def build_tech_stack(elements, s):
    elements += section_header("2. Technology Stack", s["h1"])
    tech_data = [
        ["Component", "Technology", "Purpose"],
        ["Web Framework", "Python 3.10+ / Flask 3.x", "HTTP server, routing, request handling, template rendering"],
        ["Database", "SQLite (via Python sqlite3)", "Persistent scan history, findings, logs, and metrics"],
        ["HTTP Client", "Requests + BeautifulSoup4", "Crawling, form extraction, injection probing via HTTP"],
        ["Browser Testing", "Playwright (Headless Chromium)", "DOM-level reflection verification for dynamic pages"],
        ["PDF Engine", "ReportLab 4.x", "Generates structured, branded vulnerability assessment reports"],
        ["Frontend UI", "Bootstrap 5, Chart.js 4.x", "Responsive dark dashboard with live charts and tables"],
        ["Icons", "Bootstrap Icons 1.11", "UI iconography throughout the dashboard interface"],
        ["Fonts", "Google Fonts (Inter + JetBrains Mono)", "Typography: UI text (Inter) and terminal/code (JetBrains Mono)"],
    ]
    col_widths = [100, 145, 265]
    t = Table(tech_data, colWidths=col_widths)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
        ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#CBD5E1")),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
        ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ("LEFTPADDING", (0, 0), (-1, -1), 8), ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    elements.append(t)
    elements.append(PageBreak())


def build_pipeline(elements, s):
    elements += section_header("3. How It Works â€” The Scan Pipeline", s["h1"])
    elements.append(Paragraph(
        "Every WebGuard scan executes a five-phase sequential pipeline. Each phase feeds its results "
        "into the next. The entire pipeline runs asynchronously in a background thread, streaming "
        "real-time log output to the browser console.", s["body"]))
    elements.append(Spacer(1, 10))

    phases = [
        ("Phase 1", "HTTP Security Headers & Transport Audit", "#DC2626",
         "The scanner fetches the target URL's response headers and audits them against OWASP secure "
         "header best practices. This phase requires only a single GET request and completes in seconds. "
         "Results include missing or misconfigured CSP, HSTS, X-Frame-Options, X-Content-Type-Options, "
         "Referrer-Policy, Permissions-Policy, and server banner disclosures."),

        ("Phase 2", "Cookie & Session Security Audit", "#EA580C",
         "All Set-Cookie response headers are inspected for the HttpOnly, Secure, and SameSite flags. "
         "Known session token name patterns (PHPSESSID, JSESSIONID, session, auth, jwt, etc.) are "
         "identified, and violations are reported with higher severity when they affect authentication cookies."),

        ("Phase 3", "Internal Web Crawling & Form Discovery", "#CA8A04",
         "A breadth-first crawler visits internal pages up to the configured maximum page count and depth. "
         "It strictly enforces same-domain boundaries and rate-limiting delays between requests. "
         "For each HTML page, all <form> elements are parsed: action URL, method (GET/POST), "
         "and all named input/textarea/select fields are extracted for use in Phases 4 and 5."),

        ("Phase 4", "CSRF Protection Analysis", "#16A34A",
         "Every state-changing form (POST/PUT/DELETE method) discovered in Phase 3 is inspected "
         "for an anti-CSRF synchronizer token field. Known token field naming patterns "
         "(csrf_token, _token, csrfmiddlewaretoken, authenticity_token, etc.) are matched against "
         "OWASP's synchronizer token pattern standard. Token entropy is also evaluated."),

        ("Phase 5", "Injection Analysis â€” SQLi & Reflected XSS", "#2563EB",
         "Safe, non-destructive probes are submitted to all discovered URL query parameters and "
         "form fields. SQL Injection detection uses quote-probe syntax error matching across "
         "six DBMS engines. XSS detection uses unique alphanumeric canary markers and "
         "context-aware HTML parsing. Playwright headless Chromium performs a final DOM-level "
         "verification pass to confirm browser-rendered reflections."),
    ]

    for tag, title, color, desc in phases:
        block = [
            [Paragraph(f"<b>{tag}</b>",
                        ParagraphStyle("PT", fontName="Helvetica-Bold", fontSize=10,
                                        textColor=colors.HexColor(color))),
             [Paragraph(f"<b>{title}</b>",
                         ParagraphStyle("PH", fontName="Helvetica-Bold", fontSize=11,
                                         textColor=colors.HexColor("#0F172A"), leading=15)),
              Paragraph(desc,
                         ParagraphStyle("PB", fontName="Helvetica", fontSize=9.5,
                                         leading=14, textColor=colors.HexColor("#334155")))]]
        ]
        t = Table(block, colWidths=[52, 458])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#FAFAFA")),
            ("BOX", (0, 0), (-1, -1), 1, colors.HexColor(color)),
            ("LEFTBORDERPADDING", (0, 0), (0, -1), 0),
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F1F5F9")),
            ("TOPPADDING", (0, 0), (-1, -1), 10), ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
            ("LEFTPADDING", (0, 0), (-1, -1), 10), ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        elements.append(t)
        elements.append(Spacer(1, 8))
    elements.append(PageBreak())


def build_modules(elements, s):
    elements += section_header("4. Core Scanning Modules", s["h1"])

    modules = [
        ("Web Crawler  (scanner/crawler.py)", "#0284C7", [
            "Breadth-first link discovery with same-domain boundary enforcement",
            "Configurable: Max Pages (default 15), Max Depth (default 2), Delay (default 0.3s), Timeout (default 7s)",
            "Skips mailto:, javascript:, tel: links and external domains automatically",
            "Extracts full form metadata: action URL, method, all named input fields",
            "Flags administrative/destructive action forms (logout, delete, scan/new) to avoid unsafe submissions",
        ]),
        ("SQL Injection Detector  (scanner/sqli.py)", "#DC2626", [
            "Tests URL query parameters and HTML form inputs with four safe, non-destructive probes",
            "Probe types: Single quote error probe, double quote probe, Boolean-True, Boolean-False",
            "Error matching covers: MySQL/MariaDB, PostgreSQL, SQLite, MS SQL Server, Oracle, ODBC/JDBC",
            "Confirmed finding: DBMS syntax error matched in response body",
            "Suspected finding: HTTP 500 Internal Server Error triggered by quote probe on HTTP 200 baseline",
            "Never performs UPDATE, INSERT, DROP, or any data-extraction SELECT",
        ]),
        ("Reflected XSS Detector  (scanner/xss.py)", "#7C3AED", [
            "Generates a unique inert alphanumeric canary marker per test: wgxss_<8-char-hex>",
            "Harmless probe: marker<wg_marker>  â€” a valid but non-functional custom HTML element name",
            "Context-aware reflection parsing via BeautifulSoup: body tag injection, attribute breakouts, script blocks",
            "Confirmed finding: custom tag appears rendered in DOM, or unescaped brackets/quotes detected",
            "Suspected finding: canary marker reflected but not clearly unescaped",
            "Playwright headless Chromium performs DOM-level verification on the rendered page",
        ]),
        ("HTTP Security Header Analyzer  (scanner/headers.py)", "#0284C7", [
            "Content-Security-Policy: checks for absence and flags weak directives (unsafe-inline, unsafe-eval, wildcard *)",
            "Strict-Transport-Security: validates presence on HTTPS origins, flags plaintext HTTP",
            "X-Frame-Options: checks for DENY or SAMEORIGIN (or equivalent CSP frame-ancestors)",
            "X-Content-Type-Options: validates nosniff directive",
            "Referrer-Policy: checks for absence and unsafe-url / no-referrer-when-downgrade policies",
            "Permissions-Policy: flags absence of browser feature restriction header",
            "Server & X-Powered-By: flags banners that expose exact version numbers",
        ]),
        ("Session & Cookie Security Analyzer  (scanner/session.py)", "#059669", [
            "Parses all raw Set-Cookie header lines from the response",
            "Identifies probable session/auth cookies by name pattern matching (17+ patterns)",
            "Checks: HttpOnly flag (blocks JS access â€” mitigates XSS cookie theft)",
            "Checks: Secure flag (prevents transmission over unencrypted HTTP)",
            "Checks: SameSite attribute (Lax or Strict mitigates CSRF cross-site submission)",
            "Flags SameSite=None without Secure (invalid as per browser specifications)",
            "Higher severity for violations on known session identifier cookies",
        ]),
        ("CSRF Analyzer  (scanner/csrf.py)", "#B45309", [
            "Inspects only state-changing forms: POST, PUT, DELETE methods",
            "Matches 9+ known anti-CSRF token field naming conventions (csrf_token, _token, csrfmiddlewaretoken, etc.)",
            "Flags completely absent CSRF tokens as Confirmed Medium findings",
            "Flags tokens with blank or trivially guessable values (e.g. '1', 'true') as Suspected",
            "Flags sensitive actions (password, secret) submitted via HTTP GET as a method violation",
        ]),
    ]

    for mod_name, color, points in modules:
        header_row = [[Paragraph(f"<b>{mod_name}</b>",
                                   ParagraphStyle("MH", fontName="Helvetica-Bold", fontSize=11,
                                                   textColor=colors.HexColor(color)))]]
        header_t = Table(header_row, colWidths=[510])
        header_t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
            ("BOX", (0, 0), (-1, -1), 1.5, colors.HexColor(color)),
            ("TOPPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ("LEFTPADDING", (0, 0), (-1, -1), 12),
        ]))
        elements.append(header_t)

        for pt in points:
            elements.append(Paragraph(f"â€¢ {pt}", s["bullet"]))
        elements.append(Spacer(1, 10))

    elements.append(PageBreak())


def build_dashboard(elements, s):
    elements += section_header("5. The Cybersecurity Dashboard", s["h1"])
    elements.append(Paragraph(
        "The WebGuard dashboard at <b>http://127.0.0.1:5000</b> provides a central security operations "
        "view with live metrics and historical trends. It uses a professional dark theme with neon "
        "cyan/emerald accents inspired by real Security Operations Center (SOC) interfaces.", s["body"]))
    elements.append(Spacer(1, 10))

    widgets = [
        ("Metric Cards (top row)",
         "Displays four live counters: Total Scans, High Severity Findings, Total Findings, and Average Health Score."),
        ("Severity Doughnut Chart (Chart.js)",
         "Visualizes the cumulative distribution of High / Medium / Low / Informational findings across all historical scans."),
        ("Vulnerability Categories Bar Chart (Chart.js)",
         "Horizontal bar chart showing the top 6 most frequently detected vulnerability types by name."),
        ("Recent Assessments Table",
         "Lists the last 6 scans with target URL, status (live pulse indicator), health score, severity breakdown (H/M/L/I badges), and quick action links."),
        ("Live Scan Console (results page)",
         "On the active scan results page, a terminal-style window streams the real-time scanner log output with 2-second polling intervals."),
        ("Findings Table with Filters",
         "Interactive table on the results page with one-click severity filters (All / High / Medium / Low / Info) and a text search box."),
        ("Finding Detail Modal",
         "Click 'Details' on any row to open a full detail modal showing: URL, parameter, OWASP/CWE mapping, description, evidence code box, and OWASP remediation steps."),
    ]

    for widget, desc in widgets:
        elements.append(info_box(widget, desc))
        elements.append(Spacer(1, 5))
    elements.append(PageBreak())


def build_usage(elements, s):
    elements += section_header("6. Running a Scan â€” Step by Step", s["h1"])

    steps = [
        ("Step 1: Launch the Application",
         "Open PowerShell in the project directory and run:\n\n"
         ".\\venv\\Scripts\\Activate.ps1\n"
         "python app.py\n\n"
         "The server starts on http://127.0.0.1:5000. Keep this terminal open."),

        ("Step 2: Open the Dashboard",
         "Open your web browser and navigate to:\n\nhttp://127.0.0.1:5000\n\n"
         "You will see the Security Operations Dashboard with metric cards and charts."),

        ("Step 3: Configure a New Scan",
         "Click 'New Scan' in the top navigation bar, or go to:\n\nhttp://127.0.0.1:5000/scan/new\n\n"
         "For a quick demo, click the 'Quick-Fill Local Sandbox' button to auto-populate the target URL."),

        ("Step 4: Set Scan Parameters",
         "Configure the following parameters:\n"
         "- Target URL: Enter the full URL (e.g. http://127.0.0.1:5000/sandbox)\n"
         "- Max Pages: Maximum pages to crawl (default: 15)\n"
         "- Max Depth: Maximum link-follow depth (default: 2)\n"
         "- Rate Limit Delay: Seconds between requests (default: 0.3)\n"
         "- Request Timeout: Seconds before a request is abandoned (default: 7)\n"
         "- Playwright Toggle: Enable/disable headless browser DOM verification\n"
         "- Module Toggles: Enable or disable individual security analyzers"),

        ("Step 5: Confirm Authorization",
         "Check the mandatory authorization confirmation checkbox. This is a legal and ethical "
         "acknowledgment that you own or have explicit written permission to test the target. "
         "The scan cannot proceed without this confirmation."),

        ("Step 6: Launch the Assessment",
         "Click 'Launch Assessment Scan'. You are immediately redirected to the live monitoring "
         "console for that scan. The scanner runs in a background thread â€” you do not need to "
         "keep the tab open, but you can watch real-time progress in the terminal window."),

        ("Step 7: Review Results",
         "When the scan completes (status turns green 'Completed'), the findings table populates "
         "automatically. Use the severity filter buttons (All / High / Medium / Low / Info) and "
         "the search box to navigate findings. Click 'Details' on any row for full technical context."),

        ("Step 8: Download the PDF Report",
         "Click the 'Download PDF Report' button (unlocked when scan completes). The PDF is "
         "generated on-demand and saved to the reports/ directory. It contains an executive summary, "
         "severity tables, all findings with evidence, and OWASP-aligned remediation guidance."),
    ]

    for i, (title, desc) in enumerate(steps, 1):
        title_p = Paragraph(f"<b>{title}</b>",
                             ParagraphStyle("SH", fontName="Helvetica-Bold", fontSize=11,
                                             textColor=colors.HexColor("#0F172A"), leading=15))
        # Split code blocks from description
        if "\n\n" in desc:
            parts = desc.split("\n\n")
            body_parts = []
            for part in parts:
                part = part.strip()
                if part.startswith(("http://", ".\\", "python ", "playwright ")):
                    body_parts.append(code_block(part))
                else:
                    body_parts.append(Paragraph(part.replace("\n", "<br/>"),
                                                 ParagraphStyle("SD", fontName="Helvetica",
                                                                 fontSize=9.5, leading=14,
                                                                 textColor=colors.HexColor("#334155"))))
        else:
            body_parts = [Paragraph(desc.replace("\n", "<br/>"),
                                     ParagraphStyle("SD2", fontName="Helvetica", fontSize=9.5,
                                                     leading=14, textColor=colors.HexColor("#334155")))]

        block = [[title_p]] + [[p] for p in body_parts]
        t = Table(block, colWidths=[510])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#FAFAFA")),
            ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#E2E8F0")),
            ("TOPPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ("LEFTPADDING", (0, 0), (-1, -1), 12), ("RIGHTPADDING", (0, 0), (-1, -1), 12),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EFF6FF")),
            ("BOX", (0, 0), (-1, 0), 0, colors.white),
        ]))
        elements.append(KeepTogether([t, Spacer(1, 8)]))
    elements.append(PageBreak())


def build_results(elements, s):
    elements += section_header("7. Understanding Scan Results", s["h1"])

    elements.append(Paragraph("Severity Classification", s["h2"]))
    sev_rows = [
        ("High",   "#DC2626",
         "Direct exploitation risk: SQL Injection, confirmed XSS, critical auth bypass",
         ("-25 points per finding", "Immediate â€” within 48 hours")),
        ("Medium", "#EA580C",
         "Significant risk: CSRF, missing security headers, insecure cookies, HTTPS downgrade",
         ("-10 points per finding", "High priority â€” within 14 days")),
        ("Low",    "#CA8A04",
         "Hardening gaps: weak header values, version banners, permissive policies",
         ("-3 points per finding",  "Standard â€” within 30 days")),
        ("Info",   "#2563EB",
         "Informational advisories: missing optional hardening headers, best-practice gaps",
         ("-0.5 points per finding", "Best practice review")),
    ]
    elements.append(sev_badge_table(sev_rows))
    elements.append(Spacer(1, 14))

    elements.append(Paragraph("Confidence Levels", s["h2"]))
    conf_data = [
        ["Confidence", "Meaning", "Example"],
        ["Confirmed",
         "Direct technical evidence was observed in the response. "
         "A database error signature matched, or a canary tag appeared unencoded in the DOM.",
         "DBMS error text matched in HTTP 500 response body"],
        ["Suspected",
         "A behavioral anomaly was observed that is consistent with a vulnerability but "
         "could not be definitively confirmed through response analysis alone.",
         "HTTP 500 triggered by quote probe on previously HTTP 200 baseline"],
    ]
    ct = Table(conf_data, colWidths=[85, 270, 155])
    ct.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
        ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#CBD5E1")),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
        ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ("LEFTPADDING", (0, 0), (-1, -1), 8), ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    elements.append(ct)
    elements.append(Spacer(1, 14))

    elements.append(Paragraph("Every Finding Record Contains", s["h2"]))
    fields = [
        ("Target URL", "The exact URL where the vulnerability was discovered or assessed"),
        ("Affected Parameter", "The specific query parameter, form field, or HTTP header involved"),
        ("Vulnerability Type", "Descriptive name of the vulnerability category"),
        ("Severity", "High / Medium / Low / Info â€” CVSS-aligned risk tier"),
        ("Confidence", "Confirmed (direct evidence) or Suspected (behavioral indicator)"),
        ("OWASP Category", "e.g. A03:2021-Injection, A05:2021-Security Misconfiguration"),
        ("CWE Identifier", "e.g. CWE-89 (SQL Injection), CWE-79 (XSS), CWE-352 (CSRF)"),
        ("Observed Evidence", "Exact response data, error text, or canary marker context that triggered the finding"),
        ("Description", "Plain-language explanation of the vulnerability and its real-world impact"),
        ("OWASP Remediation", "Step-by-step developer fix referencing OWASP defensive standards"),
    ]
    for field, desc in fields:
        elements.append(info_box(field, desc,
                                  title_color="#0F172A", bg_color="#FAFAFA", border_color="#E2E8F0"))
        elements.append(Spacer(1, 4))
    elements.append(PageBreak())


def build_pdf_report(elements, s):
    elements += section_header("8. The Generated PDF Report", s["h1"])
    elements.append(Paragraph(
        "WebGuard generates a fully structured PDF security audit report using the ReportLab engine. "
        "Reports are saved to the <b>reports/</b> directory as "
        "<b>WebGuard_Scan_Report_&lt;ScanID&gt;.pdf</b> and can be downloaded directly from the browser.", s["body"]))
    elements.append(Spacer(1, 10))

    sections = [
        ("Report Header", "Target URL, scan timestamps (start and end), pages crawled, forms audited, and health score with color-coded risk rating."),
        ("Executive Summary", "Plain-language overview of assessment methodology and finding distribution for non-technical stakeholders."),
        ("Severity Breakdown Table", "Count of High / Medium / Low / Informational findings with risk impact descriptions and recommended SLA timelines."),
        ("Detailed Technical Findings", "One block per vulnerability: URL, parameter, OWASP/CWE mapping, technical description, observed evidence (code box), and step-by-step remediation."),
        ("Methodology & Legal Disclaimer", "Confirmation that only non-destructive, authorized assessment techniques were used."),
        ("Running Page Numbers", "Two-pass canvas rendering ensures accurate 'Page X of Y' numbering and repeating header/footer on every page."),
    ]

    for sec, desc in sections:
        elements.append(info_box(sec, desc, title_color="#0F172A", bg_color="#F8FAFC", border_color="#CBD5E1"))
        elements.append(Spacer(1, 6))
    elements.append(PageBreak())


def build_health_score(elements, s):
    elements += section_header("9. Security Health Score", s["h1"])
    elements.append(Paragraph(
        "WebGuard assigns every completed scan a <b>Security Health Score</b> from 0 to 100. "
        "This single number gives teams and stakeholders an instant risk posture indicator.", s["body"]))
    elements.append(Spacer(1, 10))
    elements.append(Paragraph("Calculation Formula", s["h2"]))
    elements.append(code_block(
        "Health Score = MAX(0, 100 - Penalty)\n\n"
        "Penalty = (High Count Ã— 25) + (Medium Count Ã— 10) + (Low Count Ã— 3) + (Info Count Ã— 0.5)\n\n"
        "Examples:\n"
        "  1 High + 2 Medium findings  â†’  100 - (25 + 20)    = 55  (MODERATE RISK)\n"
        "  0 findings                  â†’  100 - 0             = 100 (GOOD / LOW RISK)\n"
        "  4 High + 5 Medium + 3 Low   â†’  100 - (100+50+9)   = 0   (CRITICAL / HIGH RISK)"))
    elements.append(Spacer(1, 12))

    rating_data = [
        ["Score Range", "Risk Rating", "Recommended Action"],
        ["85 â€“ 100", "GOOD / LOW RISK", "Schedule periodic re-assessment"],
        ["60 â€“ 84", "MODERATE RISK",  "Remediate Medium+ findings within 14 days"],
        ["0 â€“ 59",  "CRITICAL / HIGH RISK", "Immediate remediation of all High findings required"],
    ]
    rt = Table(rating_data, colWidths=[100, 150, 260])
    rt.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9.5),
        ("TEXTCOLOR", (0, 1), (1, 1), colors.HexColor("#16A34A")),
        ("TEXTCOLOR", (0, 2), (1, 2), colors.HexColor("#CA8A04")),
        ("TEXTCOLOR", (0, 3), (1, 3), colors.HexColor("#DC2626")),
        ("FONTNAME", (0, 1), (1, -1), "Helvetica-Bold"),
        ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#CBD5E1")),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
        ("TOPPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("LEFTPADDING", (0, 0), (-1, -1), 10), ("RIGHTPADDING", (0, 0), (-1, -1), 10),
    ]))
    elements.append(rt)
    elements.append(PageBreak())


def build_sandbox(elements, s):
    elements += section_header("10. Built-In Test Sandbox", s["h1"])
    elements.append(Paragraph(
        "WebGuard includes a self-contained intentionally vulnerable test target at "
        "<b>http://127.0.0.1:5000/sandbox</b>. It runs inside the same Flask server and "
        "requires no external tools or configuration. It is designed exclusively for demonstrating "
        "WebGuard's detection capabilities in a safe, controlled environment.", s["body"]))
    elements.append(Spacer(1, 10))

    endpoints = [
        ["/sandbox", "GET", "Sandbox home with links to all test endpoints. Missing all security headers."],
        ["/sandbox/search?q=...", "GET", "Reflected XSS: query parameter 'q' is reflected unencoded in the response body."],
        ["/sandbox/profile?id=...", "GET", "SQL Injection: quote in 'id' parameter triggers a simulated DB syntax error (HTTP 500)."],
        ["/sandbox/feedback", "POST", "CSRF: POST form without any anti-CSRF synchronizer token field."],
    ]

    ep_header = ["Endpoint", "Method", "Vulnerability Demonstrated"]
    ep_data = [ep_header] + endpoints
    ep_t = Table(ep_data, colWidths=[160, 55, 295])
    ep_t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, 1), (1, -1), "Courier"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
        ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#CBD5E1")),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
        ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ("LEFTPADDING", (0, 0), (-1, -1), 8), ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    elements.append(ep_t)
    elements.append(Spacer(1, 12))

    elements.append(Paragraph("Quick Sandbox Scan", s["h2"]))
    elements.append(Paragraph(
        "On the sandbox page, click <b>'Scan This Sandbox Now'</b> to immediately "
        "launch a pre-configured full assessment against all sandbox endpoints with one click. "
        "Expected findings on a clean sandbox scan:", s["body"]))
    elements.append(Spacer(1, 6))
    expected = [
        "SQL Injection (Confirmed, High) â€” /sandbox/profile?id parameter",
        "Reflected XSS (Confirmed, High) â€” /sandbox/search?q parameter",
        "Missing Anti-CSRF Token (Confirmed, Medium) â€” /sandbox/feedback POST form",
        "Missing Content-Security-Policy (Confirmed, Medium) â€” HTTP headers",
        "Cleartext HTTP Communication (Confirmed, Medium) â€” Transport layer",
        "Missing X-Frame-Options (Confirmed, Medium) â€” Anti-clickjacking",
        "Missing X-Content-Type-Options (Confirmed, Low) â€” MIME sniffing",
        "Missing Referrer-Policy (Confirmed, Low) â€” URL leakage",
        "Server Version Disclosure (Confirmed, Low) â€” Werkzeug banner",
        "Missing Permissions-Policy (Confirmed, Info) â€” Feature restriction",
    ]
    for item in expected:
        elements.append(Paragraph(f"â€¢ {item}", s["bullet"]))
    elements.append(PageBreak())


def build_installation(elements, s):
    elements += section_header("11. Windows Installation & Launch Guide", s["h1"])

    elements.append(Paragraph("Prerequisites", s["h2"]))
    elements.append(Paragraph("â€¢ Python 3.10 or higher (download from python.org)", s["bullet"]))
    elements.append(Paragraph("â€¢ pip package manager (bundled with Python 3.4+)", s["bullet"]))
    elements.append(Paragraph("â€¢ PowerShell or Windows Command Prompt", s["bullet"]))
    elements.append(Spacer(1, 10))

    elements.append(Paragraph("1 â€” Set Up Virtual Environment", s["h2"]))
    elements.append(code_block(
        "cd C:\\Users\\risha\\OneDrive\\Desktop\\Minor_project\n\n"
        "# Create virtual environment (if not already done)\n"
        "python -m venv venv\n\n"
        "# Activate (PowerShell)\n"
        ".\\venv\\Scripts\\Activate.ps1\n\n"
        "# If blocked by execution policy, run once:\n"
        "Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned\n\n"
        "# Activate (Command Prompt alternative)\n"
        "venv\\Scripts\\activate.bat"))

    elements.append(Spacer(1, 10))
    elements.append(Paragraph("2 â€” Install Dependencies", s["h2"]))
    elements.append(code_block(
        "pip install -r requirements.txt\n\n"
        "# Install Playwright browser binaries\n"
        "playwright install chromium"))

    elements.append(Spacer(1, 10))
    elements.append(Paragraph("3 â€” Start WebGuard", s["h2"]))
    elements.append(code_block("python app.py"))

    elements.append(Spacer(1, 10))
    elements.append(Paragraph("4 â€” Application URLs", s["h2"]))
    url_data = [
        ["Dashboard", "http://127.0.0.1:5000"],
        ["New Scan Configuration", "http://127.0.0.1:5000/scan/new"],
        ["Scan History & Archives", "http://127.0.0.1:5000/history"],
        ["Built-in Test Sandbox", "http://127.0.0.1:5000/sandbox"],
    ]
    url_t = Table(url_data, colWidths=[180, 330])
    url_t.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTNAME", (1, 0), (1, -1), "Courier"),
        ("FONTSIZE", (0, 0), (-1, -1), 9.5),
        ("TEXTCOLOR", (1, 0), (1, -1), colors.HexColor("#0284C7")),
        ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#CBD5E1")),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
        ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
        ("TOPPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("LEFTPADDING", (0, 0), (-1, -1), 10), ("RIGHTPADDING", (0, 0), (-1, -1), 10),
    ]))
    elements.append(url_t)
    elements.append(Spacer(1, 10))

    elements.append(Paragraph("5 â€” Run Automated Tests", s["h2"]))
    elements.append(code_block(
        "# Unit tests (7 tests, fast, no network required)\n"
        "python -m unittest tests/test_webguard.py\n\n"
        "# Live end-to-end integration scan\n"
        "python tests/test_live_scan.py"))
    elements.append(PageBreak())


def build_ethics(elements, s):
    elements += section_header("12. Safety & Ethical Use Policy", s["h1"])

    warnings = [
        ("AUTHORIZATION REQUIRED",
         "You must have explicit written permission from the target system's owner before running any "
         "WebGuard scan. Unauthorized scanning may be illegal under the Computer Fraud and Abuse Act (CFAA), "
         "UK Computer Misuse Act, IT Act (India), or equivalent legislation in your jurisdiction.",
         "#DC2626", "#FEF2F2", "#FECACA"),

        ("NON-DESTRUCTIVE TESTING ONLY",
         "WebGuard is engineered to use only safe, inert probes. It does NOT: execute JavaScript alert() payloads, "
         "run destructive SQL (DROP, INSERT, UPDATE, DELETE), attempt to extract database contents, "
         "launch denial-of-service attacks, or test for credentials. Every probe is designed to trigger "
         "observable application behavior without causing damage.",
         "#B45309", "#FFFBEB", "#FDE68A"),

        ("STRICT DOMAIN SCOPE",
         "The crawler enforces strict same-domain boundaries. It will never follow links to external domains, "
         "CDN resources, or third-party services. All injection probes are sent exclusively to "
         "the hostname of the target URL provided at scan configuration.",
         "#0284C7", "#EFF6FF", "#BFDBFE"),

        ("RESPONSIBLE DISCLOSURE",
         "If you discover real vulnerabilities in production systems using WebGuard, follow responsible "
         "disclosure practices: report privately to the system owner, allow reasonable remediation time "
         "before any public disclosure, and do not use findings for malicious purposes.",
         "#059669", "#ECFDF5", "#A7F3D0"),
    ]

    for title, desc, title_color, bg, border in warnings:
        t = info_box(title, desc, title_color=title_color, bg_color=bg, border_color=border)
        elements.append(t)
        elements.append(Spacer(1, 8))


# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# Main Build
# â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def build_guide():
    os.makedirs(os.path.dirname(OUTPUT_PATH), exist_ok=True)

    doc = SimpleDocTemplate(
        OUTPUT_PATH,
        pagesize=letter,
        leftMargin=40, rightMargin=40,
        topMargin=50, bottomMargin=50
    )

    s = make_styles()
    elements = []

    build_cover(elements, s)
    build_toc(elements, s)
    build_overview(elements, s)
    build_tech_stack(elements, s)
    build_pipeline(elements, s)
    build_modules(elements, s)
    build_dashboard(elements, s)
    build_usage(elements, s)
    build_results(elements, s)
    build_pdf_report(elements, s)
    build_health_score(elements, s)
    build_sandbox(elements, s)
    build_installation(elements, s)
    build_ethics(elements, s)

    doc.build(elements, canvasmaker=NumberedCanvas)
    print(f"\nâœ…  WebGuard User Guide generated successfully!")
    print(f"ðŸ“„  File: {OUTPUT_PATH}")
    print(f"ðŸ“¦  Size: {os.path.getsize(OUTPUT_PATH):,} bytes\n")
    return OUTPUT_PATH


if __name__ == "__main__":
    build_guide()
