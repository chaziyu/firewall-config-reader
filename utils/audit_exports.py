"""In-memory Excel Preventive Maintenance (PM) audit report generator."""

from __future__ import annotations

import io
from typing import Any

from utils.config_audit import ConfigAuditReport

_MAX_CELL_LEN = 32767


def _safe_str(val: Any) -> str:
    return str(val if val is not None else "")[:_MAX_CELL_LEN]


def _style_worksheet(ws, widths: list[int], *, freeze: str = "A2", auto_filter: bool = True) -> None:
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    if ws.max_row >= 1:
        for cell in ws[1]:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = PatternFill("solid", fgColor="23415B")

    for row in ws.iter_rows():
        for cell in row:
            if cell.data_type == "f" or (
                isinstance(cell.value, str) and cell.value.startswith(("=", "+", "-", "@"))
            ):
                cell.data_type = "s"
            cell.alignment = Alignment(vertical="top", wrap_text=True)

    for idx, width in enumerate(widths, start=1):
        ws.column_dimensions[get_column_letter(idx)].width = width

    if freeze:
        ws.freeze_panes = freeze
    if auto_filter and ws.max_row >= 1 and ws.max_column >= 1:
        ws.auto_filter.ref = ws.dimensions


def build_audit_excel(
    report: ConfigAuditReport,
    *,
    exposure_findings: list[dict[str, Any]] | None = None,
) -> bytes:
    """Generate a multi-sheet PM Audit Report workbook in memory and return .xlsx bytes."""
    from openpyxl import Workbook

    wb = Workbook()
    exp_list = list(exposure_findings or ())
    s = report.summary

    # 1. Audit Summary (first sheet)
    ws_sum = wb.active
    ws_sum.title = "Audit Summary"
    ws_sum.append(["Metric", "Value"])
    summary_rows = [
        ("Hostname", s.get("hostname", report.hostname)),
        ("Vendor", s.get("vendor", report.vendor)),
        ("Total Policies", s.get("total_policies", 0)),
        ("Enabled Policies", s.get("enabled_policies", 0)),
        ("Disabled Policies", s.get("disabled_policies", 0)),
        ("High Risk Findings", s.get("high_risks", 0)),
        ("Medium Risk Findings", s.get("medium_risks", 0)),
        ("Low Risk Findings", s.get("low_risks", 0)),
        ("Public Exposure Findings", len(exp_list)),
        ("Total Address Objects", s.get("total_addresses", 0)),
        ("Orphan Address Objects", s.get("orphan_addresses", 0)),
        ("Total Service Objects", s.get("total_services", 0)),
        ("Orphan Service Objects", s.get("orphan_services", 0)),
        ("Group Reference Cycles", s.get("group_cycles", 0)),
    ]
    for k, v in summary_rows:
        ws_sum.append([k, v])
    if report.object_usage.cycles:
        ws_sum.append(["Detected Cycles", "; ".join(report.object_usage.cycles)])
    _style_worksheet(ws_sum, [32, 48], freeze="A2", auto_filter=False)

    # 2. Policy Risks
    ws_risk = wb.create_sheet("Policy Risks")
    ws_risk.append(
        [
            "Severity",
            "Scope",
            "Rule ID",
            "Rule Name",
            "Finding",
            "Src Zone",
            "Dst Zone",
            "Source",
            "Destination",
            "Service",
            "Action",
            "Recommendation",
        ]
    )
    for item in report.policy_risks:
        ws_risk.append(
            [
                item.severity.upper(),
                _safe_str(item.scope),
                _safe_str(item.rule_id),
                _safe_str(item.rule_name),
                _safe_str(item.summary),
                _safe_str(item.src_zones),
                _safe_str(item.dst_zones),
                _safe_str(item.src_addrs),
                _safe_str(item.dst_addrs),
                _safe_str(item.services),
                _safe_str(item.action),
                _safe_str(item.recommendation),
            ]
        )
    _style_worksheet(ws_risk, [12, 14, 10, 24, 42, 18, 18, 26, 26, 20, 12, 46])

    # 3. Orphan Objects
    ws_orph = wb.create_sheet("Orphan Objects")
    ws_orph.append(["Scope", "Kind", "Name", "Object Type", "Value / Members", "Comment"])
    for item in report.object_usage.orphan_addresses + report.object_usage.orphan_services:
        ws_orph.append(
            [
                _safe_str(item.scope),
                _safe_str(item.kind),
                _safe_str(item.name),
                _safe_str(item.obj_type),
                _safe_str(item.value_or_members),
                _safe_str(item.comment),
            ]
        )
    _style_worksheet(ws_orph, [14, 12, 28, 16, 44, 34])

    # 4. Object Usage
    ws_use = wb.create_sheet("Object Usage")
    ws_use.append(
        [
            "Scope",
            "Kind",
            "Name",
            "Object Type",
            "Direct Refs",
            "Indirect Refs",
            "Status",
            "Referenced By",
        ]
    )
    for item in report.object_usage.entries:
        ws_use.append(
            [
                _safe_str(item.scope),
                _safe_str(item.kind),
                _safe_str(item.name),
                _safe_str(item.obj_type),
                item.direct_refs,
                item.indirect_refs,
                _safe_str(item.status),
                _safe_str(item.referenced_by),
            ]
        )
    _style_worksheet(ws_use, [14, 12, 28, 16, 12, 14, 12, 60])

    # 5. Public Exposure (optional)
    if exp_list:
        ws_exp = wb.create_sheet("Public Exposure")
        ws_exp.append(
            ["Severity", "Scope", "Interface / VIP", "IP", "Exposed Services", "Restrictions & Notes"]
        )
        for item in exp_list:
            sev = "Critical" if item.get("severity") == "critical" else "Warning"
            svcs = ", ".join(item.get("display_protocols") or item.get("protocols") or ())
            ws_exp.append(
                [
                    sev,
                    _safe_str(item.get("scope", "-")),
                    _safe_str(item.get("interface", "-")),
                    _safe_str(item.get("ip", "-")),
                    _safe_str(svcs),
                    _safe_str(item.get("note", "-")),
                ]
            )
        _style_worksheet(ws_exp, [14, 14, 26, 20, 28, 46])

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()
