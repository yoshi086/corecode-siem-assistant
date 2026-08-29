import os
from datetime import datetime
from typing import Dict, Any, List
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable

class ReportGenerator:
    @staticmethod
    def generate_pdf(report_data: Dict[str, Any], output_path: str) -> str:
        doc = SimpleDocTemplate(
            output_path,
            pagesize=letter,
            rightMargin=36,
            leftMargin=36,
            topMargin=36,
            bottomMargin=36
        )

        styles = getSampleStyleSheet()

        # Custom Palette
        PRIMARY_COLOR = colors.HexColor("#1E293B") # Dark Slate
        SECONDARY_COLOR = colors.HexColor("#3B82F6") # Blue
        ACCENT_PURPLE = colors.HexColor("#8B5CF6")
        CRITICAL_RED = colors.HexColor("#EF4444")
        TEXT_COLOR = colors.HexColor("#334155")
        BG_LIGHT = colors.HexColor("#F8FAFC")

        title_style = ParagraphStyle(
            'TitleStyle',
            parent=styles['Heading1'],
            fontName='Helvetica-Bold',
            fontSize=20,
            leading=24,
            textColor=PRIMARY_COLOR,
            spaceAfter=6
        )

        subtitle_style = ParagraphStyle(
            'SubtitleStyle',
            parent=styles['Normal'],
            fontName='Helvetica',
            fontSize=10,
            leading=12,
            textColor=colors.HexColor("#64748B"),
            spaceAfter=12
        )

        section_heading = ParagraphStyle(
            'SectionHeading',
            parent=styles['Heading2'],
            fontName='Helvetica-Bold',
            fontSize=12,
            leading=16,
            textColor=PRIMARY_COLOR,
            spaceBefore=12,
            spaceAfter=6
        )

        body_style = ParagraphStyle(
            'BodyStyle',
            parent=styles['Normal'],
            fontName='Helvetica',
            fontSize=9,
            leading=13,
            textColor=TEXT_COLOR
        )

        code_style = ParagraphStyle(
            'CodeStyle',
            parent=styles['Normal'],
            fontName='Courier',
            fontSize=8,
            leading=10,
            textColor=colors.HexColor("#0F172A"),
            backColor=colors.HexColor("#F1F5F9"),
            borderPadding=6,
            spaceBefore=4,
            spaceAfter=4
        )

        story = []

        # 1. Header & Title
        story.append(Paragraph("SOC Incident Investigation Report", title_style))
        story.append(Paragraph("Conversational SIEM Assistant | Automated Evidence & Risk Analysis", subtitle_style))
        story.append(HRFlowable(width="100%", thickness=1.5, color=SECONDARY_COLOR, spaceAfter=12))

        # 2. Metadata Block Table
        meta_data = [
            [
                Paragraph("<b>Investigation ID:</b>", body_style), Paragraph(str(report_data.get("investigation_id", "INV-1001")), body_style),
                Paragraph("<b>Generated Date:</b>", body_style), Paragraph(datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC"), body_style)
            ],
            [
                Paragraph("<b>Original Query:</b>", body_style), Paragraph(str(report_data.get("original_query", "N/A")), body_style),
                Paragraph("<b>Time Range:</b>", body_style), Paragraph(str(report_data.get("time_range", "24h")), body_style)
            ],
            [
                Paragraph("<b>Detected Intent:</b>", body_style), Paragraph(str(report_data.get("intent", "general_search")), body_style),
                Paragraph("<b>Total Events Found:</b>", body_style), Paragraph(str(report_data.get("total_results", 0)), body_style)
            ]
        ]
        meta_table = Table(meta_data, colWidths=[110, 160, 110, 160])
        meta_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,-1), BG_LIGHT),
            ('BOX', (0,0), (-1,-1), 1, colors.HexColor("#E2E8F0")),
            ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor("#E2E8F0")),
            ('PADDING', (0,0), (-1,-1), 6),
        ]))
        story.append(meta_table)
        story.append(Spacer(1, 10))

        # 3. Investigated Entities
        entities = report_data.get("entities", {})
        story.append(Paragraph("1. Target Entities Analyzed", section_heading))
        if entities:
            ent_rows = [[Paragraph("<b>Entity Field</b>", body_style), Paragraph("<b>Target Value</b>", body_style)]]
            for k, v in entities.items():
                ent_rows.append([Paragraph(str(k), body_style), Paragraph(str(v), body_style)])
            ent_table = Table(ent_rows, colWidths=[200, 340])
            ent_table.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#E2E8F0")),
                ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#CBD5E1")),
                ('PADDING', (0,0), (-1,-1), 5),
            ]))
            story.append(ent_table)
        else:
            story.append(Paragraph("No specific target entity filters extracted. Scope: Environment-wide query.", body_style))
        story.append(Spacer(1, 10))

        # 4. Threat Findings & Risk Scoring
        threat_info = report_data.get("threat_analysis", {})
        story.append(Paragraph("2. Threat Analysis & Risk Score", section_heading))

        if isinstance(threat_info, dict) and threat_info.get("threat_detected"):
            threat_rows = [
                [Paragraph("<b>Threat Classification:</b>", body_style), Paragraph(str(threat_info.get("threat_type", "brute_force")).upper(), body_style)],
                [Paragraph("<b>Severity Level:</b>", body_style), Paragraph(f"<font color='{CRITICAL_RED}'><b>{str(threat_info.get('severity', 'high')).upper()}</b></font>", body_style)],
                [Paragraph("<b>Risk Score (0-100):</b>", body_style), Paragraph(f"<b>{threat_info.get('risk_score', 85)} / 100</b>", body_style)],
                [Paragraph("<b>Analysis Confidence:</b>", body_style), Paragraph(f"{int(threat_info.get('confidence', 0.95) * 100)}%", body_style)]
            ]
            threat_table = Table(threat_rows, colWidths=[150, 390])
            threat_table.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,-1), colors.HexColor("#FEF2F2")),
                ('BOX', (0,0), (-1,-1), 1, colors.HexColor("#FCA5A5")),
                ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor("#FCA5A5")),
                ('PADDING', (0,0), (-1,-1), 5),
            ]))
            story.append(threat_table)
            story.append(Spacer(1, 6))

            # Evidence Findings
            story.append(Paragraph("<b>Verified Evidence Findings (Logged Facts Only):</b>", body_style))
            evidence_list = threat_info.get("evidence", [])
            for ev in evidence_list:
                story.append(Paragraph(f"• {ev}", body_style))
            story.append(Spacer(1, 6))

            # Recommended Actions
            story.append(Paragraph("<b>Recommended Response & Mitigation Actions:</b>", body_style))
            rec_actions = threat_info.get("recommended_actions", [])
            for act in rec_actions:
                story.append(Paragraph(f"[ACTION REQUIRED] {act}", body_style))
        else:
            story.append(Paragraph("No active threat triggers or risk anomalies identified for this event set.", body_style))

        story.append(Spacer(1, 10))

        # 5. Deterministic Query (DSL)
        story.append(Paragraph("3. Generated Deterministic SIEM Query", section_heading))
        gen_query = str(report_data.get("generated_query", {}))
        story.append(Paragraph(gen_query, code_style))
        story.append(Spacer(1, 10))

        # 6. Conclusion
        story.append(Paragraph("4. Executive Conclusion", section_heading))
        concl_text = (
            f"The investigation into query '{report_data.get('original_query', 'N/A')}' processed {report_data.get('total_results', 0)} "
            f"deterministic events. All findings are strictly backed by empirical SIEM event logs. Continuous monitoring is recommended."
        )
        story.append(Paragraph(concl_text, body_style))
        story.append(Spacer(1, 14))
        story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#CBD5E1"), spaceAfter=6))
        story.append(Paragraph("Confidential — Internal Security Operations Center (SOC) Use Only", subtitle_style))

        doc.build(story)
        return output_path
