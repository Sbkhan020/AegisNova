"""Scan report rendering. PDF is generated manually with the standard
library only (no new dependency): a minimal, valid multi-page PDF with a
correct cross-reference table."""

import json
import textwrap


def _escape(text: str) -> str:
    return (
        text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        .encode("latin-1", "replace").decode("latin-1")
    )


def build_report_pdf(lines: list[str]) -> bytes:
    """Render plain-text lines as a simple A4 PDF (Helvetica, paginated)."""
    wrapped: list[str] = []
    for line in lines:
        wrapped.extend(textwrap.wrap(line, width=95) or [""])
    per_page = 46
    pages = [wrapped[i : i + per_page] for i in range(0, len(wrapped), per_page)] or [[""]]

    objects: list[bytes] = []

    def add(body: bytes) -> int:
        objects.append(body)
        return len(objects)  # 1-based object number

    font_id = 3
    page_ids = []
    content_ids = []
    # Reserve: 1=Catalog, 2=Pages, 3=Font, then page/content pairs.
    next_id = 4
    for _ in pages:
        page_ids.append(next_id)
        content_ids.append(next_id + 1)
        next_id += 2

    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    add(b"<< /Type /Catalog /Pages 2 0 R >>")
    add(f"<< /Type /Pages /Kids [{kids}] /Count {len(pages)} >>".encode())
    add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    assert len(objects) == font_id
    for page_lines, page_id, content_id in zip(pages, page_ids, content_ids):
        stream_lines = ["BT /F1 11 Tf 14 TL 48 800 Td"]
        for index, line in enumerate(page_lines):
            if index:
                stream_lines.append("T*")
            stream_lines.append(f"({_escape(line)}) Tj")
        stream_lines.append("ET")
        stream = "\n".join(stream_lines).encode("latin-1", "replace")
        add(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            f"/Resources << /Font << /F1 {font_id} 0 R >> >> "
            f"/Contents {content_id} 0 R >>".encode()
        )
        add(b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream")

    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for number, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{number} 0 obj\n".encode() + body + b"\nendobj\n"
    xref_at = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode()
    out += b"0000000000 65535 f \n"
    for offset in offsets:
        out += f"{offset:010d} 00000 n \n".encode()
    out += (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
        f"startxref\n{xref_at}\n%%EOF\n"
    ).encode()
    return bytes(out)


def report_lines(report: dict) -> list[str]:
    scan = report["scan"]
    lines = [
        "AegisNova Scan Report",
        "=" * 40,
        f"Report ID: {scan['id']}",
        f"Generated: {report['generated_at']}",
        f"Type: {scan['type']}",
        f"Subject: {scan['subject']}",
        f"Risk: {scan['risk']}  Score: {scan['score']}/100 (heuristic indicator, not a probability)",
        f"Scanned at: {scan.get('created_at') or 'unknown'}",
        "",
        "Summary",
        "-" * 40,
        str(scan.get("summary") or ""),
        "",
        "Findings",
        "-" * 40,
    ]
    findings = scan.get("findings") or []
    details = scan.get("finding_details") or []
    weights = {d.get("finding"): d.get("weight") for d in details if isinstance(d, dict)}
    if findings:
        for finding in findings:
            weight = weights.get(finding)
            suffix = f" (+{weight})" if isinstance(weight, int) else ""
            lines.append(f"- {finding}{suffix}")
    else:
        lines.append("- None recorded")
    metadata = scan.get("metadata") or {}
    if metadata:
        lines += ["", "Metadata", "-" * 40]
        for key, value in sorted(metadata.items()):
            if isinstance(value, (dict, list)):
                value = json.dumps(value, ensure_ascii=False, sort_keys=True)
            lines.append(f"{key}: {value}")
    lines += ["", report["disclaimer"]]
    return lines
