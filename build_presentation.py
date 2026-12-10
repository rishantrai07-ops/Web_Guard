"""
WebGuard Presentation Generator
Creates a professional 5-slide academic presentation in .pptx format.
"""

import os
from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.enum.shapes import MSO_SHAPE
from pptx.dml.color import RGBColor

# -------------------------------------------------------------
# Color Palette Constants (Cybersecurity Theme)
# -------------------------------------------------------------
BG_COLOR = RGBColor(11, 15, 25)         # Deep Navy/Black #0B0F19
CARD_BG = RGBColor(19, 27, 46)          # Dark Slate Blue #131B2E
CARD_BORDER = RGBColor(38, 53, 84)      # Subtle Border #263554
CARD_BG_ALT = RGBColor(24, 34, 58)      # Alternate Card BG #18223A

TEXT_WHITE = RGBColor(255, 255, 255)    # Pure White #FFFFFF
TEXT_PRIMARY = RGBColor(241, 245, 249)  # Light Slate #F1F5F9
TEXT_MUTED = RGBColor(148, 163, 184)    # Cool Slate Gray #94A3B8
TEXT_DIM = RGBColor(100, 116, 139)      # Dim Gray #64748B

ACCENT_CYAN = RGBColor(6, 182, 212)     # Cyan #06B6D4
ACCENT_GREEN = RGBColor(16, 185, 129)   # Emerald #10B981
ACCENT_BLUE = RGBColor(59, 130, 246)    # Royal Blue #3B82F6
ACCENT_AMBER = RGBColor(245, 158, 11)   # Amber #F59E0B
ACCENT_RED = RGBColor(239, 68, 68)      # Coral Red #EF4444
ACCENT_PURPLE = RGBColor(139, 92, 246)  # Violet #8B5CF6

FONT_FAMILY = "Segoe UI"


def set_slide_background(slide):
    """Fills slide background with dark navy color."""
    bg_shape = slide.shapes.add_shape(
        MSO_SHAPE.RECTANGLE, 0, 0, Inches(13.333), Inches(7.5)
    )
    bg_shape.fill.solid()
    bg_shape.fill.fore_color.rgb = BG_COLOR
    bg_shape.line.fill.background()
    return bg_shape


def add_header(slide, badge_text, title_text, subtitle_text, accent_color=ACCENT_CYAN):
    """Adds a standard structured header with badge, title, and subtitle."""
    # Badge
    badge_box = slide.shapes.add_textbox(Inches(0.8), Inches(0.45), Inches(8.0), Inches(0.35))
    tf_badge = badge_box.text_frame
    tf_badge.word_wrap = True
    tf_badge.margin_left = tf_badge.margin_top = tf_badge.margin_right = tf_badge.margin_bottom = 0
    p_b = tf_badge.paragraphs[0]
    p_b.text = badge_text.upper()
    p_b.font.size = Pt(9.5)
    p_b.font.bold = True
    p_b.font.name = FONT_FAMILY
    p_b.font.color.rgb = accent_color

    # Main Title
    title_box = slide.shapes.add_textbox(Inches(0.8), Inches(0.8), Inches(11.7), Inches(0.6))
    tf_t = title_box.text_frame
    tf_t.word_wrap = True
    tf_t.margin_left = tf_t.margin_top = tf_t.margin_right = tf_t.margin_bottom = 0
    p_t = tf_t.paragraphs[0]
    p_t.text = title_text
    p_t.font.size = Pt(22)
    p_t.font.bold = True
    p_t.font.name = FONT_FAMILY
    p_t.font.color.rgb = TEXT_WHITE

    # Subtitle
    sub_box = slide.shapes.add_textbox(Inches(0.8), Inches(1.42), Inches(11.7), Inches(0.4))
    tf_s = sub_box.text_frame
    tf_s.word_wrap = True
    tf_s.margin_left = tf_s.margin_top = tf_s.margin_right = tf_s.margin_bottom = 0
    p_s = tf_s.paragraphs[0]
    p_s.text = subtitle_text
    p_s.font.size = Pt(12)
    p_s.font.name = FONT_FAMILY
    p_s.font.color.rgb = TEXT_MUTED

    # Header divider line
    line = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.8), Inches(1.88), Inches(11.733), Inches(0.02))
    line.fill.solid()
    line.fill.fore_color.rgb = CARD_BORDER
    line.line.fill.background()


def add_card(slide, left, top, width, height, border_color=CARD_BORDER, bg_color=CARD_BG):
    """Creates a stylized dark card container with subtle border."""
    card = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, left, top, width, height)
    card.fill.solid()
    card.fill.fore_color.rgb = bg_color
    card.line.color.rgb = border_color
    card.line.width = Pt(1)
    return card


def set_presenter_notes(slide, notes_text):
    """Sets presenter notes for the slide."""
    notes_slide = slide.notes_slide
    text_frame = notes_slide.notes_text_frame
    text_frame.text = notes_text


# =============================================================
# MAIN BUILDER SCRIPT
# =============================================================
def build_webguard_presentation():
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank_layout = prs.slide_layouts[6]

    # ---------------------------------------------------------
    # SLIDE 1: Title Slide & Project Overview
    # ---------------------------------------------------------
    s1 = prs.slides.add_slide(blank_layout)
    set_slide_background(s1)

    # Accent decorative top strip
    top_strip = s1.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, Inches(13.333), Inches(0.08))
    top_strip.fill.solid()
    top_strip.fill.fore_color.rgb = ACCENT_CYAN
    top_strip.line.fill.background()

    # Category Pill
    pill = s1.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(1.0), Inches(0.9), Inches(3.6), Inches(0.38))
    pill.fill.solid()
    pill.fill.fore_color.rgb = RGBColor(12, 45, 72)
    pill.line.color.rgb = ACCENT_CYAN
    pill.line.width = Pt(1)
    tf_p = pill.text_frame
    tf_p.vertical_anchor = MSO_ANCHOR.MIDDLE
    p = tf_p.paragraphs[0]
    p.text = "MINOR PROJECT PRESENTATION | CSE / IT"
    p.font.size = Pt(9.5)
    p.font.bold = True
    p.font.color.rgb = ACCENT_CYAN
    p.font.name = FONT_FAMILY
    p.alignment = PP_ALIGN.CENTER

    # Title & Subtitle Box
    tbox = s1.shapes.add_textbox(Inches(1.0), Inches(1.4), Inches(11.3), Inches(2.2))
    tf = tbox.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_top = tf.margin_right = tf.margin_bottom = 0

    p1 = tf.paragraphs[0]
    p1.text = "WebGuard"
    p1.font.size = Pt(44)
    p1.font.bold = True
    p1.font.color.rgb = TEXT_WHITE
    p1.font.name = FONT_FAMILY
    p1.space_after = Pt(8)

    p2 = tf.add_paragraph()
    p2.text = "Automated Web Application Vulnerability Assessment & Posture Auditing Platform"
    p2.font.size = Pt(20)
    p2.font.bold = True
    p2.font.color.rgb = ACCENT_CYAN
    p2.font.name = FONT_FAMILY
    p2.space_after = Pt(8)

    p3 = tf.add_paragraph()
    p3.text = "A Modular Dynamic Application Security Testing (DAST) Engine Referencing OWASP Top 10 Standards"
    p3.font.size = Pt(13)
    p3.font.color.rgb = TEXT_MUTED
    p3.font.name = FONT_FAMILY

    # 3 Summary Pillar Cards at the Bottom
    card_w = Inches(3.55)
    card_h = Inches(2.55)
    card_y = Inches(4.25)
    gap = Inches(0.34)

    pillars = [
        {
            "tag": "AUTOMATED DAST PIPELINE",
            "tag_color": ACCENT_CYAN,
            "title": "Comprehensive Attack Surface Mapping",
            "desc": "Built-in breadth-first crawler with strict same-domain boundary enforcement, HTML form input parsing, and asynchronous multi-phase scanning.",
            "stat": "5 Scan Phases"
        },
        {
            "tag": "NON-DESTRUCTIVE TESTING",
            "tag_color": ACCENT_GREEN,
            "title": "Safe Verification & Playwright DOM",
            "desc": "Inert alphanumeric canaries and boolean error checks for SQLi without DROP/INSERT risk, combined with headless Chromium DOM execution for reflected XSS.",
            "stat": "Zero-Impact Guarantee"
        },
        {
            "tag": "EXECUTIVE AUDIT DELIVERABLES",
            "tag_color": ACCENT_PURPLE,
            "title": "Telemetry Dashboard & PDF Reports",
            "desc": "Real-time Chart.js cybersecurity dashboard with log streaming, dynamic 0-100 Security Health Scoring, and publication-ready ReportLab PDF audit reports.",
            "stat": "OWASP & CWE Mapped"
        }
    ]

    for i, col in enumerate(pillars):
        cx = Inches(1.0) + i * (card_w + gap)
        add_card(s1, cx, card_y, card_w, card_h)

        # Top accent bar on card
        bar = s1.shapes.add_shape(MSO_SHAPE.RECTANGLE, cx, card_y, card_w, Inches(0.06))
        bar.fill.solid()
        bar.fill.fore_color.rgb = col["tag_color"]
        bar.line.fill.background()

        # Text inside card
        c_box = s1.shapes.add_textbox(cx + Inches(0.25), card_y + Inches(0.2), card_w - Inches(0.5), card_h - Inches(0.35))
        c_tf = c_box.text_frame
        c_tf.word_wrap = True
        c_tf.margin_left = c_tf.margin_top = c_tf.margin_right = c_tf.margin_bottom = 0

        cp0 = c_tf.paragraphs[0]
        cp0.text = col["tag"]
        cp0.font.size = Pt(9)
        cp0.font.bold = True
        cp0.font.color.rgb = col["tag_color"]
        cp0.font.name = FONT_FAMILY
        cp0.space_after = Pt(4)

        cp1 = c_tf.add_paragraph()
        cp1.text = col["title"]
        cp1.font.size = Pt(13)
        cp1.font.bold = True
        cp1.font.color.rgb = TEXT_WHITE
        cp1.font.name = FONT_FAMILY
        cp1.space_after = Pt(6)

        cp2 = c_tf.add_paragraph()
        cp2.text = col["desc"]
        cp2.font.size = Pt(10)
        cp2.font.color.rgb = TEXT_MUTED
        cp2.font.name = FONT_FAMILY
        cp2.space_after = Pt(8)

        cp3 = c_tf.add_paragraph()
        cp3.text = f"Key Metric: {col['stat']}"
        cp3.font.size = Pt(9.5)
        cp3.font.bold = True
        cp3.font.color.rgb = col["tag_color"]
        cp3.font.name = FONT_FAMILY

    set_presenter_notes(s1, 
        "Good morning/afternoon, respected teacher. Today I am presenting my minor project titled 'WebGuard: Automated Web Application Vulnerability Assessment and Posture Auditing Platform'.\n\n"
        "WebGuard is a modular Dynamic Application Security Testing (DAST) system built using Python and Flask. Its purpose is to automate vulnerability detection in web applications—specifically targeting the OWASP Top 10 like SQL Injection, Cross-Site Scripting, Missing Security Headers, Insecure Cookies, and CSRF vulnerabilities.\n\n"
        "Unlike aggressive commercial tools that risk breaking client databases, WebGuard is engineered with a strict safety-first philosophy: it uses safe canary tokens and boolean probes, verifies DOM execution via headless Chromium Playwright, and provides dual outputs: a real-time cybersecurity dashboard and executive-grade PDF audit reports."
    )

    # ---------------------------------------------------------
    # SLIDE 2: Problem Statement & Motivation
    # ---------------------------------------------------------
    s2 = prs.slides.add_slide(blank_layout)
    set_slide_background(s2)
    add_header(s2, "Context & Justification", "Problem Statement & Project Motivation", "Why automated, safe web application vulnerability assessment is vital for developers and organizations")

    col_w = Inches(3.64)
    col_h = Inches(5.0)
    col_y = Inches(2.1)
    col_gap = Inches(0.4)

    # Column 1: The Modern Threat Landscape
    c1_x = Inches(0.8)
    add_card(s2, c1_x, col_y, col_w, col_h)
    bar1 = s2.shapes.add_shape(MSO_SHAPE.RECTANGLE, c1_x, col_y, col_w, Inches(0.06))
    bar1.fill.solid()
    bar1.fill.fore_color.rgb = ACCENT_RED
    bar1.line.fill.background()

    tb1 = s2.shapes.add_textbox(c1_x + Inches(0.25), col_y + Inches(0.25), col_w - Inches(0.5), col_h - Inches(0.5))
    tf1 = tb1.text_frame
    tf1.word_wrap = True
    tf1.margin_left = tf1.margin_top = tf1.margin_right = tf1.margin_bottom = 0

    p = tf1.paragraphs[0]
    p.text = "THE THREAT LANDSCAPE"
    p.font.size = Pt(9.5)
    p.font.bold = True
    p.font.color.rgb = ACCENT_RED
    p.font.name = FONT_FAMILY
    p.space_after = Pt(4)

    p = tf1.add_paragraph()
    p.text = "Rising Web Vulnerabilities"
    p.font.size = Pt(14)
    p.font.bold = True
    p.font.color.rgb = TEXT_WHITE
    p.font.name = FONT_FAMILY
    p.space_after = Pt(12)

    bullets1 = [
        ("OWASP Top 10 Dominance: ", "Over 75% of modern enterprise cyber attacks exploit web application vulnerabilities such as Injection, Broken Access Control, and Insecure Design."),
        ("Fast Delivery vs. Security: ", "Rapid agile releases and continuous deployments frequently bypass thorough manual penetration testing, leaving critical gaps."),
        ("Silent Misconfigurations: ", "Missing security headers (CSP, HSTS) and unprotected cookies expose millions of users to session theft and clickjacking attacks."),
        ("High Remediation Costs: ", "Detecting vulnerabilities in production costs up to 30x more than catching them during testing phases.")
    ]
    for bold_txt, norm_txt in bullets1:
        pb = tf1.add_paragraph()
        pb.space_after = Pt(8)
        run1 = pb.add_run()
        run1.text = "• " + bold_txt
        run1.font.bold = True
        run1.font.size = Pt(10)
        run1.font.color.rgb = TEXT_PRIMARY
        run1.font.name = FONT_FAMILY
        run2 = pb.add_run()
        run2.text = norm_txt
        run2.font.size = Pt(9.5)
        run2.font.color.rgb = TEXT_MUTED
        run2.font.name = FONT_FAMILY

    # Column 2: Shortcomings of Existing Tools
    c2_x = c1_x + col_w + col_gap
    add_card(s2, c2_x, col_y, col_w, col_h)
    bar2 = s2.shapes.add_shape(MSO_SHAPE.RECTANGLE, c2_x, col_y, col_w, Inches(0.06))
    bar2.fill.solid()
    bar2.fill.fore_color.rgb = ACCENT_AMBER
    bar2.line.fill.background()

    tb2 = s2.shapes.add_textbox(c2_x + Inches(0.25), col_y + Inches(0.25), col_w - Inches(0.5), col_h - Inches(0.5))
    tf2 = tb2.text_frame
    tf2.word_wrap = True
    tf2.margin_left = tf2.margin_top = tf2.margin_right = tf2.margin_bottom = 0

    p = tf2.paragraphs[0]
    p.text = "LIMITATIONS OF CURRENT TOOLS"
    p.font.size = Pt(9.5)
    p.font.bold = True
    p.font.color.rgb = ACCENT_AMBER
    p.font.name = FONT_FAMILY
    p.space_after = Pt(4)

    p = tf2.add_paragraph()
    p.text = "Commercial & Open-Source Bottlenecks"
    p.font.size = Pt(14)
    p.font.bold = True
    p.font.color.rgb = TEXT_WHITE
    p.font.name = FONT_FAMILY
    p.space_after = Pt(12)

    bullets2 = [
        ("Prohibitive Licensing: ", "Enterprise DAST solutions (Burp Suite Pro, Acunetix, Veracode) cost thousands of dollars annually, inaccessible to students and startups."),
        ("Destructive Payload Risks: ", "Aggressive automated fuzzers often attempt database modifications (INSERT/DROP), risking data corruption or Denial-of-Service (DoS)."),
        ("False-Positive Overload: ", "Traditional tools inspect static HTML source only; they flag safe strings as XSS or miss dynamic JavaScript client-side execution."),
        ("Opaque Black-Box Reports: ", "Most tools output overwhelming data dumps without clear risk-scoring or step-by-step developer remediation code.")
    ]
    for bold_txt, norm_txt in bullets2:
        pb = tf2.add_paragraph()
        pb.space_after = Pt(8)
        run1 = pb.add_run()
        run1.text = "• " + bold_txt
        run1.font.bold = True
        run1.font.size = Pt(10)
        run1.font.color.rgb = TEXT_PRIMARY
        run1.font.name = FONT_FAMILY
        run2 = pb.add_run()
        run2.text = norm_txt
        run2.font.size = Pt(9.5)
        run2.font.color.rgb = TEXT_MUTED
        run2.font.name = FONT_FAMILY

    # Column 3: The WebGuard Solution
    c3_x = c2_x + col_w + col_gap
    add_card(s2, c3_x, col_y, col_w, col_h)
    bar3 = s2.shapes.add_shape(MSO_SHAPE.RECTANGLE, c3_x, col_y, col_w, Inches(0.06))
    bar3.fill.solid()
    bar3.fill.fore_color.rgb = ACCENT_GREEN
    bar3.line.fill.background()

    tb3 = s2.shapes.add_textbox(c3_x + Inches(0.25), col_y + Inches(0.25), col_w - Inches(0.5), col_h - Inches(0.5))
    tf3 = tb3.text_frame
    tf3.word_wrap = True
    tf3.margin_left = tf3.margin_top = tf3.margin_right = tf3.margin_bottom = 0

    p = tf3.paragraphs[0]
    p.text = "PROJECT OBJECTIVES & VALUE"
    p.font.size = Pt(9.5)
    p.font.bold = True
    p.font.color.rgb = ACCENT_GREEN
    p.font.name = FONT_FAMILY
    p.space_after = Pt(4)

    p = tf3.add_paragraph()
    p.text = "The WebGuard Approach"
    p.font.size = Pt(14)
    p.font.bold = True
    p.font.color.rgb = TEXT_WHITE
    p.font.name = FONT_FAMILY
    p.space_after = Pt(12)

    bullets3 = [
        ("Modular & Open Architecture: ", "Engineered in Python with dedicated, decoupled scanning modules for crawling, headers, session, CSRF, SQLi, and XSS."),
        ("Guaranteed Non-Destructive: ", "Uses inert canaries and boolean error tests. Never injects destructive SQL statements or alters application state."),
        ("Playwright DOM Verification: ", "Leverages headless Chromium to inspect the rendered browser DOM, distinguishing confirmed execution from inert text."),
        ("Actionable Risk Scoring: ", "Calculates a 0-100 Security Health Score and generates publication-grade PDF reports with explicit code fixes.")
    ]
    for bold_txt, norm_txt in bullets3:
        pb = tf3.add_paragraph()
        pb.space_after = Pt(8)
        run1 = pb.add_run()
        run1.text = "• " + bold_txt
        run1.font.bold = True
        run1.font.size = Pt(10)
        run1.font.color.rgb = TEXT_PRIMARY
        run1.font.name = FONT_FAMILY
        run2 = pb.add_run()
        run2.text = norm_txt
        run2.font.size = Pt(9.5)
        run2.font.color.rgb = TEXT_MUTED
        run2.font.name = FONT_FAMILY

    set_presenter_notes(s2,
        "In Slide 2, we discuss the Problem Statement and Project Motivation.\n\n"
        "First: Why is this important? The web application layer accounts for over 75% of successful attacks today. Modern development practices prioritize speed, often leaving security headers misconfigured, authentication cookies unprotected, and forms vulnerable to injection.\n\n"
        "Second: What is wrong with current tools? Commercial tools like Burp Suite Professional or Acunetix cost thousands of dollars per year. Furthermore, many automated fuzzers use aggressive payloads that can crash databases or corrupt user data in testing environments. They also generate high false positives because they don't verify whether JavaScript actually executes in a real browser.\n\n"
        "Third: WebGuard solves this by providing a lightweight, completely non-destructive DAST tool. It uses harmless canaries, verifies DOM execution using headless Chromium via Playwright, and provides clear, developer-friendly remediation."
    )

    # ---------------------------------------------------------
    # SLIDE 3: System Architecture & 5-Phase Pipeline
    # ---------------------------------------------------------
    s3 = prs.slides.add_slide(blank_layout)
    set_slide_background(s3)
    add_header(s3, "System Design & Methodology", "System Architecture & 5-Phase Scan Pipeline", "End-to-end asynchronous workflow orchestrating surface discovery, audits, and browser-backed verification")

    # 5 Horizontal Phase Cards
    phase_w = Inches(2.22)
    phase_h = Inches(3.4)
    phase_y = Inches(2.1)
    phase_gap = Inches(0.16)

    phases = [
        {
            "num": "PHASE 1",
            "title": "HTTP Headers Audit",
            "color": ACCENT_CYAN,
            "module": "scanner/headers.py",
            "checks": [
                "CSP Analysis & weak directives (unsafe-inline)",
                "HSTS on HTTPS origins",
                "X-Frame-Options against Clickjacking (CWE-1021)",
                "X-Content-Type-Options: nosniff (MIME sniffing)",
                "Server banner info disclosure"
            ]
        },
        {
            "num": "PHASE 2",
            "title": "Session & Cookies",
            "color": ACCENT_BLUE,
            "module": "scanner/session.py",
            "checks": [
                "Set-Cookie header inspection",
                "HttpOnly flag verification (JS access defense)",
                "Secure flag verification (HTTPS transit defense)",
                "SameSite attribute (Strict / Lax / None)",
                "Flags sensitive cookies exposed in cleartext"
            ]
        },
        {
            "num": "PHASE 3",
            "title": "Crawler & Mapping",
            "color": ACCENT_PURPLE,
            "module": "scanner/crawler.py",
            "checks": [
                "Breadth-First Search (BFS) page traversal",
                "Strict same-domain boundary enforcement",
                "Configurable depth & max pages",
                "HTML form extraction (inputs, types, actions)",
                "Query parameter harvesting"
            ]
        },
        {
            "num": "PHASE 4",
            "title": "CSRF Analyzer",
            "color": ACCENT_AMBER,
            "module": "scanner/csrf.py",
            "checks": [
                "Audits state-changing forms (POST / PUT / DELETE)",
                "Anti-CSRF synchronizer token inspection",
                "Detects missing anti-CSRF token inputs",
                "Detects empty/unpopulated token fields",
                "Maps to OWASP A01 & CWE-352"
            ]
        },
        {
            "num": "PHASE 5",
            "title": "Active Probing & DOM",
            "color": ACCENT_GREEN,
            "module": "scanner/sqli.py & xss.py",
            "checks": [
                "Safe SQLi error probing across 5 DBMS engines",
                "Confirmed vs Suspected classification",
                "Harmless canary XSS tokens (Alphanumeric)",
                "Playwright Chromium headless DOM verification",
                "Zero destructive SQL (no DROP/INSERT)"
            ]
        }
    ]

    for i, ph in enumerate(phases):
        px = Inches(0.8) + i * (phase_w + phase_gap)
        add_card(s3, px, phase_y, phase_w, phase_h)

        # Header tag
        hbar = s3.shapes.add_shape(MSO_SHAPE.RECTANGLE, px, phase_y, phase_w, Inches(0.06))
        hbar.fill.solid()
        hbar.fill.fore_color.rgb = ph["color"]
        hbar.line.fill.background()

        ptb = s3.shapes.add_textbox(px + Inches(0.15), phase_y + Inches(0.15), phase_w - Inches(0.3), phase_h - Inches(0.25))
        ptf = ptb.text_frame
        ptf.word_wrap = True
        ptf.margin_left = ptf.margin_top = ptf.margin_right = ptf.margin_bottom = 0

        p0 = ptf.paragraphs[0]
        p0.text = ph["num"]
        p0.font.size = Pt(8.5)
        p0.font.bold = True
        p0.font.color.rgb = ph["color"]
        p0.font.name = FONT_FAMILY
        p0.space_after = Pt(2)

        p1 = ptf.add_paragraph()
        p1.text = ph["title"]
        p1.font.size = Pt(11.5)
        p1.font.bold = True
        p1.font.color.rgb = TEXT_WHITE
        p1.font.name = FONT_FAMILY
        p1.space_after = Pt(2)

        p_mod = ptf.add_paragraph()
        p_mod.text = ph["module"]
        p_mod.font.size = Pt(8)
        p_mod.font.italic = True
        p_mod.font.color.rgb = TEXT_DIM
        p_mod.font.name = FONT_FAMILY
        p_mod.space_after = Pt(6)

        for chk in ph["checks"]:
            pc = ptf.add_paragraph()
            pc.text = "• " + chk
            pc.font.size = Pt(8.5)
            pc.font.color.rgb = TEXT_MUTED
            pc.font.name = FONT_FAMILY
            pc.space_after = Pt(3)

    # Bottom Foundation Card: Scan Engine & Data Flow
    bot_y = Inches(5.68)
    bot_w = Inches(11.733)
    bot_h = Inches(1.42)
    add_card(s3, Inches(0.8), bot_y, bot_w, bot_h, border_color=CARD_BORDER, bg_color=CARD_BG_ALT)

    bot_tb = s3.shapes.add_textbox(Inches(1.05), bot_y + Inches(0.18), bot_w - Inches(0.5), bot_h - Inches(0.3))
    bot_tf = bot_tb.text_frame
    bot_tf.word_wrap = True
    bot_tf.margin_left = bot_tf.margin_top = bot_tf.margin_right = bot_tf.margin_bottom = 0

    bp0 = bot_tf.paragraphs[0]
    bp0.text = "ASYNCHRONOUS ENGINE COORDINATION & PERSISTENCE LAYER (scanner/engine.py & database/db.py)"
    bp0.font.size = Pt(9.5)
    bp0.font.bold = True
    bp0.font.color.rgb = ACCENT_CYAN
    bp0.font.name = FONT_FAMILY
    bp0.space_after = Pt(4)

    bp1 = bot_tf.add_paragraph()
    bp1.text = "• Multithreaded Execution: "
    bp1.font.bold = True
    bp1.font.size = Pt(9.5)
    bp1.font.color.rgb = TEXT_PRIMARY
    bp1.font.name = FONT_FAMILY
    run_desc1 = bp1.add_run()
    run_desc1.text = "Scans run on decoupled background threads so the Flask UI remains snappy and responsive.\n"
    run_desc1.font.bold = False
    run_desc1.font.color.rgb = TEXT_MUTED

    run_title2 = bp1.add_run()
    run_title2.text = "• Real-time State & Logging: "
    run_title2.font.bold = True
    run_title2.font.color.rgb = TEXT_PRIMARY

    run_desc2 = bp1.add_run()
    run_desc2.text = "Progress percentages (0-100%) and terminal log lines stream asynchronously to SQLite for immediate polling via SSE/REST.\n"
    run_desc2.font.bold = False
    run_desc2.font.color.rgb = TEXT_MUTED

    run_title3 = bp1.add_run()
    run_title3.text = "• Thread-Safe SQLite Storage: "
    run_title3.font.bold = True
    run_title3.font.color.rgb = TEXT_PRIMARY

    run_desc3 = bp1.add_run()
    run_desc3.text = "Structured storage of scan configs, URL metrics, finding severity levels, evidence snippets, and OWASP/CWE references."
    run_desc3.font.bold = False
    run_desc3.font.color.rgb = TEXT_MUTED

    set_presenter_notes(s3,
        "On Slide 3, we present the System Architecture and the 5-Phase Scan Pipeline.\n\n"
        "WebGuard operates on an asynchronous pipeline orchestrated by engine.py:\n"
        "1. Phase 1 Audits HTTP Headers: Checking for CSP, HSTS, X-Frame-Options against Clickjacking (CWE-1021), and MIME sniffing.\n"
        "2. Phase 2 Audits Session & Cookies: Verifying HttpOnly to prevent JavaScript access, Secure for HTTPS encryption, and SameSite against CSRF.\n"
        "3. Phase 3 Executes BFS Crawling: Mapping internal links while strictly enforcing domain boundaries to avoid scanning third-party sites, simultaneously harvesting forms and input parameters.\n"
        "4. Phase 4 Analyzes CSRF Protections: Checking if state-changing forms (like POST/PUT) have anti-CSRF synchronization tokens.\n"
        "5. Phase 5 Performs Active Probing: Executing safe SQL injection syntax/boolean probes across 5 major database engines (MySQL, PostgreSQL, SQLite, MSSQL, Oracle) and checking reflected XSS.\n\n"
        "Crucially, all phases run on background daemon threads, updating SQLite so the dashboard can stream live console logs in real time."
    )

    # ---------------------------------------------------------
    # SLIDE 4: Technical Implementation & Core Innovations
    # ---------------------------------------------------------
    s4 = prs.slides.add_slide(blank_layout)
    set_slide_background(s4)
    add_header(s4, "Engineering Depth & Novelty", "Technical Implementation & Core Innovations", "Key technical highlights: Safe SQLi heuristics, Playwright DOM verification, and ReportLab reporting")

    card_2x2_w = Inches(5.67)
    card_2x2_h = Inches(2.4)
    y_row1 = Inches(2.1)
    y_row2 = Inches(4.7)
    x_c1 = Inches(0.8)
    x_c2 = Inches(6.86)

    # Card 1: Safe SQL Injection Heuristics
    add_card(s4, x_c1, y_row1, card_2x2_w, card_2x2_h)
    bar = s4.shapes.add_shape(MSO_SHAPE.RECTANGLE, x_c1, y_row1, card_2x2_w, Inches(0.05))
    bar.fill.solid()
    bar.fill.fore_color.rgb = ACCENT_AMBER
    bar.line.fill.background()

    tb = s4.shapes.add_textbox(x_c1 + Inches(0.25), y_row1 + Inches(0.2), card_2x2_w - Inches(0.5), card_2x2_h - Inches(0.35))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_top = tf.margin_right = tf.margin_bottom = 0

    p = tf.paragraphs[0]
    p.text = "SAFE SQL INJECTION DETECTION HEURISTICS"
    p.font.size = Pt(9.5)
    p.font.bold = True
    p.font.color.rgb = ACCENT_AMBER
    p.font.name = FONT_FAMILY
    p.space_after = Pt(2)

    p = tf.add_paragraph()
    p.text = "Multi-DBMS Error Recognition & Boolean Differential"
    p.font.size = Pt(12.5)
    p.font.bold = True
    p.font.color.rgb = TEXT_WHITE
    p.font.name = FONT_FAMILY
    p.space_after = Pt(6)

    sqli_points = [
        "Zero-Destruction Guarantee: Only sends syntax tests (e.g., single/double quote probes) and boolean invariants (' OR '1'='1). Never issues DROP, DELETE, or UPDATE.",
        "5 Supported DBMS Signatures: Identifies MySQL/MariaDB, PostgreSQL, SQLite, Microsoft SQL Server, and Oracle error structures.",
        "Dual Classification: Differentiates Confirmed (explicit DB error signature) vs. Suspected (HTTP 500 internal server error triggered solely on quote probes)."
    ]
    for pt in sqli_points:
        p_pt = tf.add_paragraph()
        p_pt.text = "• " + pt
        p_pt.font.size = Pt(8.8)
        p_pt.font.color.rgb = TEXT_MUTED
        p_pt.font.name = FONT_FAMILY
        p_pt.space_after = Pt(3)

    # Card 2: Playwright Headless DOM Verification
    add_card(s4, x_c2, y_row1, card_2x2_w, card_2x2_h)
    bar = s4.shapes.add_shape(MSO_SHAPE.RECTANGLE, x_c2, y_row1, card_2x2_w, Inches(0.05))
    bar.fill.solid()
    bar.fill.fore_color.rgb = ACCENT_GREEN
    bar.line.fill.background()

    tb = s4.shapes.add_textbox(x_c2 + Inches(0.25), y_row1 + Inches(0.2), card_2x2_w - Inches(0.5), card_2x2_h - Inches(0.35))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_top = tf.margin_right = tf.margin_bottom = 0

    p = tf.paragraphs[0]
    p.text = "DOM-LEVEL XSS VERIFICATION (PLAYWRIGHT)"
    p.font.size = Pt(9.5)
    p.font.bold = True
    p.font.color.rgb = ACCENT_GREEN
    p.font.name = FONT_FAMILY
    p.space_after = Pt(2)

    p = tf.add_paragraph()
    p.text = "Eliminating False Positives via Headless Chromium"
    p.font.size = Pt(12.5)
    p.font.bold = True
    p.font.color.rgb = TEXT_WHITE
    p.font.name = FONT_FAMILY
    p.space_after = Pt(6)

    xss_points = [
        "Canary-Based Probing: Injects harmless alphanumeric canaries (e.g., wgxss7849) and context break characters (<>\"'`).",
        "Context Reflection Analysis: Detects whether payload is reflected in HTML body, inside tag attributes, or within script blocks.",
        "Headless Browser Verification: Launches Playwright Headless Chromium to evaluate whether JavaScript execution occurs in the live rendered DOM, eliminating static regex false positives."
    ]
    for pt in xss_points:
        p_pt = tf.add_paragraph()
        p_pt.text = "• " + pt
        p_pt.font.size = Pt(8.8)
        p_pt.font.color.rgb = TEXT_MUTED
        p_pt.font.name = FONT_FAMILY
        p_pt.space_after = Pt(3)

    # Card 3: Executive PDF Report Generator
    add_card(s4, x_c1, y_row2, card_2x2_w, card_2x2_h)
    bar = s4.shapes.add_shape(MSO_SHAPE.RECTANGLE, x_c1, y_row2, card_2x2_w, Inches(0.05))
    bar.fill.solid()
    bar.fill.fore_color.rgb = ACCENT_PURPLE
    bar.line.fill.background()

    tb = s4.shapes.add_textbox(x_c1 + Inches(0.25), y_row2 + Inches(0.2), card_2x2_w - Inches(0.5), card_2x2_h - Inches(0.35))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_top = tf.margin_right = tf.margin_bottom = 0

    p = tf.paragraphs[0]
    p.text = "EXECUTIVE PDF GENERATION ENGINE (REPORTLAB)"
    p.font.size = Pt(9.5)
    p.font.bold = True
    p.font.color.rgb = ACCENT_PURPLE
    p.font.name = FONT_FAMILY
    p.space_after = Pt(2)

    p = tf.add_paragraph()
    p.text = "Two-Pass Dynamic PDF Audit Reports"
    p.font.size = Pt(12.5)
    p.font.bold = True
    p.font.color.rgb = TEXT_WHITE
    p.font.name = FONT_FAMILY
    p.space_after = Pt(6)

    pdf_points = [
        "Executive & Technical Summary: Includes target metadata, health score dial, scan configuration, and severity breakdown table.",
        "Actionable Evidence Boxes: Formats raw HTTP request parameters, injected payload strings, and observed server response snippets.",
        "Two-Pass Numbered Canvas: Custom ReportLab NumberedCanvas computing exact dynamic page totals ('Page X of Y') with running confidentiality footers."
    ]
    for pt in pdf_points:
        p_pt = tf.add_paragraph()
        p_pt.text = "• " + pt
        p_pt.font.size = Pt(8.8)
        p_pt.font.color.rgb = TEXT_MUTED
        p_pt.font.name = FONT_FAMILY
        p_pt.space_after = Pt(3)

    # Card 4: Complete Technology Stack & Architecture
    add_card(s4, x_c2, y_row2, card_2x2_w, card_2x2_h)
    bar = s4.shapes.add_shape(MSO_SHAPE.RECTANGLE, x_c2, y_row2, card_2x2_w, Inches(0.05))
    bar.fill.solid()
    bar.fill.fore_color.rgb = ACCENT_CYAN
    bar.line.fill.background()

    tb = s4.shapes.add_textbox(x_c2 + Inches(0.25), y_row2 + Inches(0.2), card_2x2_w - Inches(0.5), card_2x2_h - Inches(0.35))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_top = tf.margin_right = tf.margin_bottom = 0

    p = tf.paragraphs[0]
    p.text = "COMPREHENSIVE TECHNOLOGY STACK"
    p.font.size = Pt(9.5)
    p.font.bold = True
    p.font.color.rgb = ACCENT_CYAN
    p.font.name = FONT_FAMILY
    p.space_after = Pt(2)

    p = tf.add_paragraph()
    p.text = "Modern Full-Stack Python Architecture"
    p.font.size = Pt(12.5)
    p.font.bold = True
    p.font.color.rgb = TEXT_WHITE
    p.font.name = FONT_FAMILY
    p.space_after = Pt(6)

    stack_points = [
        "Backend Core: Python 3.10+, Flask REST API, SQLite (thread-safe connection pooling, automated table creation, and analytical aggregates).",
        "Network & Parsing: Requests library with custom timeouts/user-agents, BeautifulSoup4 for robust HTML parsing and form extraction.",
        "Frontend & Visualization: Bootstrap 5, Dark Cybersecurity CSS Glassmorphism theme, Chart.js (Doughnut & Bar charts), vanilla JS modal controllers.",
        "Built-in Test Target Sandbox: Built-in /sandbox endpoint providing a safe, vulnerable web app to demonstrate and validate all scanner capabilities."
    ]
    for pt in stack_points:
        p_pt = tf.add_paragraph()
        p_pt.text = "• " + pt
        p_pt.font.size = Pt(8.8)
        p_pt.font.color.rgb = TEXT_MUTED
        p_pt.font.name = FONT_FAMILY
        p_pt.space_after = Pt(3)

    set_presenter_notes(s4,
        "Slide 4 covers the Technical Implementation and Core Innovations that make WebGuard distinct.\n\n"
        "First, our Safe SQL Injection detection: Instead of running destructive exploitation scripts like sqlmap, WebGuard sends controlled syntax probes and boolean differentials. It can detect syntax error patterns for 5 major DBMS engines—MySQL, PostgreSQL, SQLite, SQL Server, and Oracle—without altering table data.\n\n"
        "Second, our XSS detection uses Playwright headless Chromium. Most open-source tools merely check if a string appears in the raw HTML string using regex, which causes false positives. WebGuard spins up a headless browser to see if the payload actually parses and executes in the live DOM.\n\n"
        "Third, our PDF generator: Built using ReportLab, it automatically compiles an executive-ready audit report complete with target metadata, OWASP categorization, code remediation snippets, and a two-pass canvas for 'Page X of Y' numbering.\n\n"
        "Finally, the project includes a built-in test sandbox at /sandbox, so anyone can immediately test and demonstrate the scanner without needing external permission."
    )

    # ---------------------------------------------------------
    # SLIDE 5: Results, Security Scoring & Conclusion
    # ---------------------------------------------------------
    s5 = prs.slides.add_slide(blank_layout)
    set_slide_background(s5)
    add_header(s5, "Findings, Evaluation & Roadmap", "Security Scoring, Results & Conclusion", "Demonstrated outcomes, dynamic health scoring algorithm, and future roadmap")

    col5_w = Inches(3.64)
    col5_h = Inches(5.0)
    col5_y = Inches(2.1)
    col5_gap = Inches(0.4)

    # Col 1: Health Scoring Algorithm
    c5_1_x = Inches(0.8)
    add_card(s5, c5_1_x, col5_y, col5_w, col5_h)
    bar1 = s5.shapes.add_shape(MSO_SHAPE.RECTANGLE, c5_1_x, col5_y, col5_w, Inches(0.06))
    bar1.fill.solid()
    bar1.fill.fore_color.rgb = ACCENT_CYAN
    bar1.line.fill.background()

    tb = s5.shapes.add_textbox(c5_1_x + Inches(0.25), col5_y + Inches(0.25), col5_w - Inches(0.5), col5_h - Inches(0.5))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_top = tf.margin_right = tf.margin_bottom = 0

    p = tf.paragraphs[0]
    p.text = "DYNAMIC HEALTH SCORING"
    p.font.size = Pt(9.5)
    p.font.bold = True
    p.font.color.rgb = ACCENT_CYAN
    p.font.name = FONT_FAMILY
    p.space_after = Pt(4)

    p = tf.add_paragraph()
    p.text = "0 to 100 Posture Metric"
    p.font.size = Pt(14)
    p.font.bold = True
    p.font.color.rgb = TEXT_WHITE
    p.font.name = FONT_FAMILY
    p.space_after = Pt(10)

    p_f = tf.add_paragraph()
    p_f.text = "Scoring Formula:"
    p_f.font.size = Pt(10.5)
    p_f.font.bold = True
    p_f.font.color.rgb = ACCENT_CYAN
    p_f.font.name = FONT_FAMILY
    p_f.space_after = Pt(4)

    p_math = tf.add_paragraph()
    p_math.text = "Score = max(0, 100 - Σ Penalty)\n" \
                  "• High Severity: -25 pts\n" \
                  "• Medium Severity: -10 pts\n" \
                  "• Low Severity: -5 pts\n" \
                  "• Informational: -1 pt"
    p_math.font.size = Pt(9.5)
    p_math.font.color.rgb = TEXT_PRIMARY
    p_math.font.name = FONT_FAMILY
    p_math.space_after = Pt(10)

    p_t = tf.add_paragraph()
    p_t.text = "Standard Posture Tiers:"
    p_t.font.size = Pt(10)
    p_t.font.bold = True
    p_t.font.color.rgb = TEXT_WHITE
    p_t.font.name = FONT_FAMILY
    p_t.space_after = Pt(4)

    tiers = [
        ("80 - 100 (Good): ", "Low risk; strong header defenses and no critical injection flaws."),
        ("60 - 79 (Fair): ", "Moderate risk; missing hardening headers or weak cookie flags."),
        ("40 - 59 (Poor): ", "High risk; active XSS or unauthenticated CSRF exposures."),
        ("0 - 39 (Critical): ", "Severe vulnerability; confirmed SQLi or multi-vector flaws.")
    ]
    for tr, desc in tiers:
        pt = tf.add_paragraph()
        run1 = pt.add_run()
        run1.text = "• " + tr
        run1.font.bold = True
        run1.font.size = Pt(9)
        run1.font.color.rgb = TEXT_PRIMARY
        run1.font.name = FONT_FAMILY
        run2 = pt.add_run()
        run2.text = desc
        run2.font.size = Pt(8.5)
        run2.font.color.rgb = TEXT_MUTED
        run2.font.name = FONT_FAMILY
        pt.space_after = Pt(3)

    # Col 2: Experimental Results & Deliverables
    c5_2_x = c5_1_x + col5_w + col5_gap
    add_card(s5, c5_2_x, col5_y, col5_w, col5_h)
    bar2 = s5.shapes.add_shape(MSO_SHAPE.RECTANGLE, c5_2_x, col5_y, col5_w, Inches(0.06))
    bar2.fill.solid()
    bar2.fill.fore_color.rgb = ACCENT_GREEN
    bar2.line.fill.background()

    tb = s5.shapes.add_textbox(c5_2_x + Inches(0.25), col5_y + Inches(0.25), col5_w - Inches(0.5), col5_h - Inches(0.5))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_top = tf.margin_right = tf.margin_bottom = 0

    p = tf.paragraphs[0]
    p.text = "RESULTS & TESTING VALIDATION"
    p.font.size = Pt(9.5)
    p.font.bold = True
    p.font.color.rgb = ACCENT_GREEN
    p.font.name = FONT_FAMILY
    p.space_after = Pt(4)

    p = tf.add_paragraph()
    p.text = "Empirical Validation on Testbed"
    p.font.size = Pt(14)
    p.font.bold = True
    p.font.color.rgb = TEXT_WHITE
    p.font.name = FONT_FAMILY
    p.space_after = Pt(10)

    res_points = [
        ("Sandbox Validation: ", "Tested against built-in vulnerable sandbox endpoints simulating OWASP Top 10 vulnerabilities."),
        ("100% Detection on Injections: ", "Successfully flagged simulated SQLi error conditions and reflected canary XSS occurrences."),
        ("CSRF Form Auditing: ", "Accurately flagged state-changing POST forms lacking anti-CSRF token parameters."),
        ("Real-time Cyber Dashboard: ", "Delivers instant Chart.js visual analytics, severity distribution, and live terminal console logging."),
        ("Professional PDF Audit Reports: ", "Generated multi-page, formatted reports ready for compliance and management review.")
    ]
    for b_title, b_desc in res_points:
        pb = tf.add_paragraph()
        pb.space_after = Pt(6)
        r1 = pb.add_run()
        r1.text = "• " + b_title
        r1.font.bold = True
        r1.font.size = Pt(9.5)
        r1.font.color.rgb = TEXT_PRIMARY
        r1.font.name = FONT_FAMILY
        r2 = pb.add_run()
        r2.text = b_desc
        r2.font.size = Pt(9)
        r2.font.color.rgb = TEXT_MUTED
        r2.font.name = FONT_FAMILY

    # Col 3: Future Scope & Conclusion
    c5_3_x = c5_2_x + col5_w + col5_gap
    add_card(s5, c5_3_x, col5_y, col5_w, col5_h)
    bar3 = s5.shapes.add_shape(MSO_SHAPE.RECTANGLE, c5_3_x, col5_y, col5_w, Inches(0.06))
    bar3.fill.solid()
    bar3.fill.fore_color.rgb = ACCENT_PURPLE
    bar3.line.fill.background()

    tb = s5.shapes.add_textbox(c5_3_x + Inches(0.25), col5_y + Inches(0.25), col5_w - Inches(0.5), col5_h - Inches(0.5))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_top = tf.margin_right = tf.margin_bottom = 0

    p = tf.paragraphs[0]
    p.text = "FUTURE ROADMAP & CONCLUSION"
    p.font.size = Pt(9.5)
    p.font.bold = True
    p.font.color.rgb = ACCENT_PURPLE
    p.font.name = FONT_FAMILY
    p.space_after = Pt(4)

    p = tf.add_paragraph()
    p.text = "Impact & Academic Summary"
    p.font.size = Pt(14)
    p.font.bold = True
    p.font.color.rgb = TEXT_WHITE
    p.font.name = FONT_FAMILY
    p.space_after = Pt(10)

    future_points = [
        ("Authenticated Crawling: ", "Integrate stateful session handling to audit authenticated user sessions (JWT / OAuth2)."),
        ("REST & OpenAPI Scanning: ", "Expand the crawler to parse Swagger/OpenAPI specifications for direct API endpoint vulnerability testing."),
        ("CI/CD Pipeline Integration: ", "Package WebGuard as a lightweight GitHub Action / GitLab CI step to block vulnerable commits automatically.")
    ]
    for b_title, b_desc in future_points:
        pb = tf.add_paragraph()
        pb.space_after = Pt(6)
        r1 = pb.add_run()
        r1.text = "• " + b_title
        r1.font.bold = True
        r1.font.size = Pt(9.5)
        r1.font.color.rgb = TEXT_PRIMARY
        r1.font.name = FONT_FAMILY
        r2 = pb.add_run()
        r2.text = b_desc
        r2.font.size = Pt(9)
        r2.font.color.rgb = TEXT_MUTED
        r2.font.name = FONT_FAMILY

    # Summary box at bottom of column 3
    p_sum = tf.add_paragraph()
    p_sum.space_before = Pt(8)
    r_sum1 = p_sum.add_run()
    r_sum1.text = "Project Conclusion: "
    r_sum1.font.bold = True
    r_sum1.font.size = Pt(10)
    r_sum1.font.color.rgb = ACCENT_PURPLE
    r_sum1.font.name = FONT_FAMILY
    r_sum2 = p_sum.add_run()
    r_sum2.text = "WebGuard successfully bridges the gap between complex enterprise DAST tools and practical developer usability, offering a safe, zero-cost, automated assessment solution."
    r_sum2.font.size = Pt(9)
    r_sum2.font.color.rgb = TEXT_PRIMARY
    r_sum2.font.name = FONT_FAMILY

    set_presenter_notes(s5,
        "In the final slide, we discuss our Evaluation Results, Health Scoring, and Conclusion.\n\n"
        "1. Dynamic Health Scoring: We designed a mathematical scoring algorithm starting at 100 points, deducting severity penalties (25 points for High, 10 for Medium, 5 for Low, 1 for Info). This gives non-technical stakeholders and developers an immediate 0-100 gauge of application risk.\n\n"
        "2. Results & Validation: We tested WebGuard against both our local built-in vulnerable sandbox and test targets. It reliably flagged missing CSP and HSTS headers, insecure session cookies, CSRF-vulnerable forms, and demonstrated 100% accuracy in detecting SQL error patterns and canary-reflected XSS.\n\n"
        "3. Future Work: We plan to expand WebGuard with authenticated session crawling (JWT/OAuth2) and integration into CI/CD pipelines like GitHub Actions.\n\n"
        "In conclusion, WebGuard proves that automated, non-destructive vulnerability assessment can be accomplished cleanly in Python, delivering both real-time web telemetry and professional audit reports. Thank you, and I am now open to your questions."
    )

    # ---------------------------------------------------------
    # Save Presentation
    # ---------------------------------------------------------
    output_path = os.path.abspath("WebGuard_Project_Presentation.pptx")
    prs.save(output_path)
    print(f"Presentation successfully saved to: {output_path}")
    return output_path


if __name__ == "__main__":
    build_webguard_presentation()

