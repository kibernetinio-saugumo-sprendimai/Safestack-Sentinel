"""Small dependency-free, print-ready PDF exporter."""
import re
from .safeio import atomic_write

LINES_PER_PAGE = 44


def _sanitize_line(text: str) -> str:
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", str(text))
    return cleaned.encode("ascii", "replace").decode("ascii")[:110]


def _escape_pdf_text(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def write_pdf(report: dict, path: str) -> None:
    lines = ["SafeStack Sentinel"]
    if "assessment" in report:
        lines.append(f"Assessment: {report['assessment']} (score: {report['score']})")
    else:
        lines.append(f"Score: {report['score']}")
    lines.extend([f"Generated: {report['generated_at']}", ""])
    for f in report["findings"]:
        lines.append(f"{f['check']} [{f['severity']}/{f['status']}]: {f['summary']}")
    lines = [_sanitize_line(line) for line in lines]
    chunks = [lines[i:i + LINES_PER_PAGE] for i in range(0, len(lines), LINES_PER_PAGE)] or [[]]

    # Keep object 1=Catalog, 2=Pages, 3=First Page, 4=Font, 5=First Contents
    # so single-page reports preserve the minimal 5-object layout.
    page_refs = []
    extra_objects = []
    first_stream = "BT\n/F1 10 Tf\n50 780 Td\n" + "\n".join(
        f"({_escape_pdf_text(line)}) Tj 0 -16 Td" for line in chunks[0]
    ) + "\nET"
    page_refs.append("3 0 R")
    next_id = 6
    for page_lines in chunks[1:]:
        page_id = next_id
        content_id = next_id + 1
        next_id += 2
        stream = "BT\n/F1 10 Tf\n50 780 Td\n" + "\n".join(
            f"({_escape_pdf_text(line)}) Tj 0 -16 Td" for line in page_lines
        ) + "\nET"
        page_refs.append(f"{page_id} 0 R")
        extra_objects.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents {content_id} 0 R >>"
        )
        extra_objects.append(f"<< /Length {len(stream.encode('ascii'))} >>\nstream\n{stream}\nendstream")

    objects = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        f"<< /Type /Pages /Kids [{' '.join(page_refs)}] /Count {len(page_refs)} >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        f"<< /Length {len(first_stream.encode('ascii'))} >>\nstream\n{first_stream}\nendstream",
        *extra_objects,
    ]
    out = "%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"
    offsets = [0]
    for i, obj in enumerate(objects, 1):
        offsets.append(len(out.encode("latin-1")))
        out += f"{i} 0 obj\n{obj}\nendobj\n"
    xref = len(out.encode("latin-1"))
    out += f"xref\n0 {len(objects)+1}\n0000000000 65535 f \n" + "".join(f"{n:010d} 00000 n \n" for n in offsets[1:])
    out += f"trailer\n<< /Size {len(objects)+1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n"
    atomic_write(path, out.encode("latin-1"), 0o600)
