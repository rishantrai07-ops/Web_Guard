"""
WebGuard PDF Report Generator
Generates comprehensive, professional cybersecurity vulnerability assessment reports
using ReportLab, including executive summaries, severity distribution, technical evidence,
and OWASP-aligned remediation guidance.
"""

import os
from datetime import datetime
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.units import inch
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether, HRFlowable
)
from reportlab.pdfgen import canvas

REPORTS_DIR = os.path.dirname(os.path.abspath(__file__))


class NumberedCanvas(canvas.Canvas):
    """Two-pass canvas to calculate and render total page count on all footers."""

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
            self.draw_page_decorations(num_pages)
            super().showPage()
        super().save()

    def draw_page_decorations(self, page_count):
        self.saveState()
        self.setFont("Helvetica", 8)
        self.setFillColor(colors.HexColor("#64748B"))

        # Running Header (pages > 1)
        if self._pageNumber > 1:
            self.setStrokeColor(colors.HexColor("#CBD5E1"))
            self.setLineWidth(0.5)
            self.line(40, letter[1] - 40, letter[0] - 40, letter[1] - 40)
            self.drawString(40, letter[1] - 35, "WebGuard Security Assessment Report - Confidential")
            self.drawRightString(letter[0] - 40, letter[1] - 35, datetime.now().strftime("%Y-%m-%d"))

        # Running Footer
        self.setStrokeColor(colors.HexColor("#CBD5E1"))
        self.setLineWidth(0.5)
        self.line(40, 45, letter[0] - 40, 45)
        self.drawString(40, 32, "CONFIDENTIAL & PROPRIETARY — FOR AUTHORIZED AUDIT RECIPIENTS ONLY")
        self.drawRightString(letter[0] - 40, 32, f"Page {self._pageNumber} of {page_count}")
        self.restoreState()


class ReportGenerator:
    """
    Builds structured, high-visual-quality PDF security audit reports.
    """

    def __init__(self, scan_data, findings_data, output_path=None):
        self.scan = scan_data
        self.findings = findings_data
        self.scan_id = scan_data.get("id", "0")
        
        if not output_path:
            os.makedirs(REPORTS_DIR, exist_ok=True)
            self.output_path = os.path.join(REPORTS_DIR, f"WebGuard_Scan_Report_{self.scan_id}.pdf")
        else:
            self.output_path = output_path

    def generate(self):
        """Construct the PDF document flow."""
        doc = SimpleDocTemplate(
            self.output_path,
            pagesize=letter,
            leftMargin=40,
            rightMargin=40,
            topMargin=50,
            bottomMargin=50
        )

        styles = getSampleStyleSheet()

        # Custom Typographic Styles
        title_style = ParagraphStyle(
            "DocTitle",
            parent=styles["Heading1"],
            fontName="Helvetica-Bold",
            fontSize=24,
            leading=28,
            textColor=colors.HexColor("#0F172A"),
            spaceAfter=6
        )

        subtitle_style = ParagraphStyle(
            "DocSubtitle",
            parent=styles["Normal"],
            fontName="Helvetica-Bold",
            fontSize=11,
            leading=15,
            textColor=colors.HexColor("#0284C7"),
            spaceAfter=15
        )

        h1_style = ParagraphStyle(
            "SectionH1",
            parent=styles["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=14,
            leading=18,
            textColor=colors.HexColor("#0F172A"),
            spaceBefore=14,
            spaceAfter=8
        )

        body_style = ParagraphStyle(
            "NormalBody",
            parent=styles["Normal"],
            fontName="Helvetica",
            fontSize=9.5,
            leading=14,
            textColor=colors.HexColor("#334155")
        )

        label_style = ParagraphStyle(
            "FieldLabel",
            parent=styles["Normal"],
            fontName="Helvetica-Bold",
            fontSize=9,
            leading=12,
            textColor=colors.HexColor("#1E293B")
        )

        evidence_style = ParagraphStyle(
            "EvidenceBox",
            parent=styles["Normal"],
            fontName="Courier",
            fontSize=8,
            leading=11,
            textColor=colors.HexColor("#0F172A")
        )

        elements = []

        # -------------------------------------------------------------
        # Header Banner
        # -------------------------------------------------------------
        elements.append(Paragraph("WEGUARD AUDIT REPORT", subtitle_style))
        elements.append(Paragraph("Web Application Vulnerability Assessment", title_style))
        elements.append(HRFlowable(width="100%", thickness=2, color=colors.HexColor("#0284C7"), spaceAfter=15))

        # -------------------------------------------------------------
        # Scan Metadata Table
        # -------------------------------------------------------------
        target_url = self.scan.get("target_url", "N/A")
        health_score = self.scan.get("health_score", 100)
        start_time = self.scan.get("start_time", "N/A")
        end_time = self.scan.get("end_time", "N/A")
        pages_crawled = self.scan.get("pages_crawled", 0)
        forms_found = self.scan.get("forms_found", 0)

        # Health color
        if health_score >= 85:
            score_color = "#16A34A"
            rating = "GOOD / LOW RISK"
        elif health_score >= 60:
            score_color = "#CA8A04"
            rating = "MODERATE RISK"
        else:
            score_color = "#DC2626"
            rating = "CRITICAL / HIGH RISK"

        meta_data = [
            [
                Paragraph("<b>Target URL:</b>", label_style),
                Paragraph(target_url, body_style),
                Paragraph("<b>Security Health Score:</b>", label_style),
                Paragraph(f"<font color='{score_color}'><b>{health_score}/100</b> ({rating})</font>", body_style)
            ],
            [
                Paragraph("<b>Scan Started:</b>", label_style),
                Paragraph(start_time, body_style),
                Paragraph("<b>Total Findings:</b>", label_style),
                Paragraph(str(len(self.findings)), body_style)
            ],
            [
                Paragraph("<b>Scan Finished:</b>", label_style),
                Paragraph(end_time or "In Progress", body_style),
                Paragraph("<b>Pages Crawled / Forms:</b>", label_style),
                Paragraph(f"{pages_crawled} pages / {forms_found} forms", body_style)
            ]
        ]

        meta_table = Table(meta_data, colWidths=[120, 200, 110, 100])
        meta_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
            ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#E2E8F0")),
            ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ]))
        elements.append(meta_table)
        elements.append(Spacer(1, 15))

        # -------------------------------------------------------------
        # Executive Summary & Severity Breakdown
        # -------------------------------------------------------------
        elements.append(Paragraph("Executive Summary", h1_style))
        elements.append(Paragraph(
            "This document provides the technical assessment and risk audit results conducted by WebGuard. "
            "All findings are identified using safe, non-destructive methodologies in compliance with the "
            "OWASP Top 10 Application Security Framework. Findings are prioritized based on their potential "
            "impact on confidentiality, integrity, and availability.",
            body_style
        ))
        elements.append(Spacer(1, 10))

        # Severity Counts Table
        high_cnt = sum(1 for f in self.findings if f.get("severity") == "High")
        med_cnt = sum(1 for f in self.findings if f.get("severity") == "Medium")
        low_cnt = sum(1 for f in self.findings if f.get("severity") == "Low")
        info_cnt = sum(1 for f in self.findings if f.get("severity") == "Info")

        sev_data = [
            ["Severity Level", "Vulnerability Count", "Risk Impact", "OWASP Remediation SLA"],
            ["High", str(high_cnt), "Direct injection, remote code execution or complete system compromise", "Immediate (Within 48 hours)"],
            ["Medium", str(med_cnt), "CSRF, session hijacking, or cross-site scripting risks", "High Priority (Within 14 days)"],
            ["Low", str(low_cnt), "Security misconfigurations, MIME-sniffing, or info leakage", "Medium Priority (Within 30 days)"],
            ["Info", str(info_cnt), "Hardening suggestions and feature policy advisories", "Best Practice Review"]
        ]

        sev_table = Table(sev_data, colWidths=[80, 110, 220, 120])
        sev_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8.5),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#FFFFFF"), colors.HexColor("#F8FAFC")]),
            ("TEXTCOLOR", (0, 1), (0, 1), colors.HexColor("#DC2626")),
            ("TEXTCOLOR", (0, 2), (0, 2), colors.HexColor("#EA580C")),
            ("TEXTCOLOR", (0, 3), (0, 3), colors.HexColor("#CA8A04")),
            ("TEXTCOLOR", (0, 4), (0, 4), colors.HexColor("#2563EB")),
            ("FONTNAME", (0, 1), (0, -1), "Helvetica-Bold"),
            ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#CBD5E1")),
            ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        elements.append(sev_table)
        elements.append(Spacer(1, 20))

        # -------------------------------------------------------------
        # Detailed Technical Findings
        # -------------------------------------------------------------
        elements.append(Paragraph(f"Detailed Technical Findings ({len(self.findings)} Total)", h1_style))
        elements.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#E2E8F0"), spaceAfter=12))

        if not self.findings:
            elements.append(Paragraph("<b>No vulnerabilities were detected during this assessment.</b>", body_style))
        else:
            for idx, finding in enumerate(self.findings, 1):
                sev = finding.get("severity", "Info")
                conf = finding.get("confidence", "Suspected")
                vuln_type = finding.get("vulnerability_type", "Security Issue")
                f_url = finding.get("url", target_url)
                param = finding.get("parameter", "N/A")
                desc = finding.get("description", "")
                remed = finding.get("remediation", "")
                evidence = finding.get("evidence", "")
                owasp = finding.get("owasp_category", "OWASP Top 10")
                cwe = finding.get("cwe_id", "N/A")

                # Color badge
                sev_bg = {
                    "High": "#FEE2E2",
                    "Medium": "#FFEDD5",
                    "Low": "#FEF9C3",
                    "Info": "#DBEAFE"
                }.get(sev, "#F1F5F9")

                sev_fg = {
                    "High": "#991B1B",
                    "Medium": "#9A3412",
                    "Low": "#854D0E",
                    "Info": "#1E40AF"
                }.get(sev, "#334155")

                # Single finding block
                finding_elements = []

                # Heading bar
                header_text = f"<b>#{idx}. {vuln_type}</b> &nbsp;&nbsp; [<font color='{sev_fg}'><b>{sev.upper()}</b></font>] &nbsp; ({conf})"
                header_p = Paragraph(header_text, ParagraphStyle("FindingH", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=10.5, textColor=colors.HexColor("#0F172A")))
                finding_elements.append(header_p)
                finding_elements.append(Spacer(1, 5))

                # Finding details table
                detail_data = [
                    [Paragraph("<b>Target URL:</b>", label_style), Paragraph(f_url, body_style)],
                    [Paragraph("<b>Affected Parameter:</b>", label_style), Paragraph(param, body_style)],
                    [Paragraph("<b>Standard Mapping:</b>", label_style), Paragraph(f"{owasp} | {cwe}", body_style)],
                    [Paragraph("<b>Description:</b>", label_style), Paragraph(desc, body_style)],
                ]

                # Evidence block if available
                if evidence:
                    evidence_clean = evidence.replace("\n", "<br/>")
                    evidence_p = Paragraph(evidence_clean, evidence_style)
                    detail_data.append([
                        Paragraph("<b>Observed Evidence:</b>", label_style),
                        evidence_p
                    ])

                # Remediation
                remed_clean = remed.replace("\n", "<br/>")
                remed_p = Paragraph(remed_clean, body_style)
                detail_data.append([
                    Paragraph("<b>OWASP Remediation:</b>", label_style),
                    remed_p
                ])

                detail_table = Table(detail_data, colWidths=[120, 410])
                detail_table.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#FAFAFA")),
                    ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#CBD5E1")),
                    ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#F1F5F9")),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]))

                finding_elements.append(detail_table)
                finding_elements.append(Spacer(1, 14))

                elements.append(KeepTogether(finding_elements))

        # -------------------------------------------------------------
        # Methodology & Legal Disclaimer
        # -------------------------------------------------------------
        elements.append(Spacer(1, 10))
        elements.append(Paragraph("Assessment Methodology & Legal Terms", h1_style))
        disclaimer_text = (
            "<b>Authorized Scope:</b> WebGuard performs security audits strictly against explicitly configured "
            "and authorized target hostnames. Scanning utilizes safe, non-destructive test inputs and harmless markers. "
            "No data exfiltration, database alteration, or denial-of-service tests were executed. Findings represent "
            "point-in-time assessments and should be remediated following OWASP defensive standards."
        )
        elements.append(Paragraph(disclaimer_text, body_style))

        # Build document with custom canvas
        doc.build(elements, canvasmaker=NumberedCanvas)
        return self.output_path
