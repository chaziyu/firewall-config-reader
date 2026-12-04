"""Generate offline health reports; all evidence requires review."""
import io
from collections import Counter

def excel_report(rows, scanned, skipped, customer, title="Firewall Health Check"):
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment
    from openpyxl.utils import get_column_letter
    wb = Workbook()
    ws = wb.active
    ws.title = "Summary"
    ws.append([title, customer])
    ws.append(["Files inspected", scanned])
    ws.append(["Candidates skipped", skipped])
    ws.append(["Scope", "Offline snapshot; unknown does not imply healthy"])
    for status, count in sorted(Counter(str(r.get("Status","Unknown")) for r in rows).items()):
        ws.append([status,count])
    ws.column_dimensions["A"].width = 30
    ws.column_dimensions["B"].width = 70
    detail = wb.create_sheet("Findings")
    fields = ["Metric","Value","Status","Source","Line","Command","Evidence"]
    detail.append(fields)
    for row in rows:
        detail.append([str(row.get(k,""))[:32767] for k in fields])
    for sheet in wb:
        for cell in sheet[1]:
            cell.font = Font(bold=True,color="FFFFFF")
            cell.fill = PatternFill("solid",fgColor="23415B")
        for row in sheet.iter_rows():
            for cell in row:
                if cell.data_type == "f":
                    cell.data_type = "s"
                cell.alignment = Alignment(vertical="top",wrap_text=True)
    for i,w in enumerate([28,35,18,45,12,38,80],1):
        detail.column_dimensions[get_column_letter(i)].width = w
    detail.freeze_panes = "A2"
    detail.auto_filter.ref = detail.dimensions
    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()

def word_report(rows, scanned, skipped, customer, title="Firewall Health Check"):
    from docx import Document
    doc = Document()
    doc.add_heading(title,0)
    doc.add_paragraph(customer)
    doc.add_paragraph(f"Files inspected: {scanned}; candidates skipped: {skipped}. Offline snapshot only.")
    doc.add_heading("Executive summary",1)
    for status,count in sorted(Counter(str(r.get("Status","Unknown")) for r in rows).items()):
        doc.add_paragraph(f"{status}: {count}")
    doc.add_heading("Findings and evidence",1)
    for r in rows:
        doc.add_heading(str(r.get("Metric","Finding")),2)
        doc.add_paragraph(f'{r.get("Status","Unknown")}: {r.get("Value","")}')
        doc.add_paragraph(f'Source: {r.get("Source","")} | Line: {r.get("Line","")}')
        doc.add_paragraph(str(r.get("Evidence","")))
    doc.add_paragraph("Review warnings and unknown metrics against current device telemetry before making changes.")
    out=io.BytesIO()
    doc.save(out)
    return out.getvalue()

def pdf_report(rows, scanned, skipped, customer, title="Firewall Health Check"):
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
    from reportlab.lib.styles import getSampleStyleSheet
    from xml.sax.saxutils import escape
    out=io.BytesIO()
    styles=getSampleStyleSheet()
    story=[]
    def add(value, style="BodyText"):
        value = "".join(c for c in str(value) if c in "\n\t" or ord(c)>=32)
        story.append(Paragraph(escape(value).replace("\n","<br/>"),styles[style]))
    add(title,"Title")
    add(customer)
    add(f"Files inspected: {scanned}; candidates skipped: {skipped}. Offline snapshot only.")
    add("Executive summary","Heading1")
    for status,count in sorted(Counter(str(r.get("Status","Unknown")) for r in rows).items()):
        add(f"{status}: {count}")
    add("Findings and evidence","Heading1")
    for r in rows:
        add(r.get("Metric","Finding"),"Heading2")
        add(f'{r.get("Status","Unknown")}: {r.get("Value","")}')
        add(f'Source: {r.get("Source","")} | Line: {r.get("Line","")}')
        add(r.get("Evidence",""))
        story.append(Spacer(1,8))
    add("Review warnings and unknown metrics against current device telemetry before making changes.")
    SimpleDocTemplate(out).build(story)
    return out.getvalue()
