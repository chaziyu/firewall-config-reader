"""
tsf/file_preview.py
===================
Reads a single file from the TSF session directory and returns its content
in a safe, paginated form for display in the viewer panel.

Design decisions
----------------
* We read at most MAX_READ_BYTES from any file regardless of its reported
  size, so a maliciously-large or accidentally-huge log file cannot OOM
  the Streamlit server.
* Binary files (detected heuristically) are refused with a friendly
  message rather than garbled output.
* The returned PreviewResult carries pages: list[list[str]] — a list of
  pages, each page being a list of lines.  The UI can render one page at
  a time without holding the entire file in memory as a rendered widget.
* Line numbers are 1-based and returned alongside the content so the UI
  can jump to a specific line (e.g. from a content-search result).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

# ── Configuration ─────────────────────────────────────────────────────────────

LINES_PER_PAGE = 500  # lines shown per paginated page
BINARY_DETECT_BYTES = 8192  # bytes sampled for binary detection
_SCAN_CHUNK_BYTES = 1024 * 1024  # 1 MB chunk size for offset indexing
_MAX_PAGE_READ_BYTES = 10 * 1024 * 1024  # per-page read safety cap

# Extensions we will attempt to render as text
VIEWABLE_EXTENSIONS: set[str] = {
    ".txt",
    ".log",
    ".xml",
    ".cfg",
    ".conf",
    ".csv",
    ".json",
    ".out",
    ".html",
    ".htm",
    ".ini",
    ".yaml",
    ".yml",
    ".sh",
    ".py",
    ".md",
    ".rst",
    ".tsv",
    ".properties",
    ".env",
    ".text",
    ".lst",
    ".dat",
}

BINARY_DETECT_BYTES = 8192  # bytes sampled for binary detection


# ── Data structures ───────────────────────────────────────────────────────────


@dataclass
class PreviewResult:
    success: bool
    is_binary: bool = False
    truncated: bool = False
    total_lines: int = 0
    total_pages: int = 0
    pages: list[list[tuple[int, str]]] = field(default_factory=list)
    error: str = ""
    file_size_bytes: int = 0
    encoding: str = "utf-8"
    file_path: Path | None = None
    lines_per_page: int = LINES_PER_PAGE
    page_offsets: list[int] = field(default_factory=list)


# ── Public API ────────────────────────────────────────────────────────────────


def _detect_encoding(sample: bytes) -> str:
    """Detect UTF-8 vs Latin-1 from a header sample, tolerating split trailing multibyte chars."""
    if not sample:
        return "utf-8"
    try:
        sample.decode("utf-8")
        return "utf-8"
    except UnicodeDecodeError as exc:
        if exc.start >= max(0, len(sample) - 4):
            try:
                sample[: exc.start].decode("utf-8")
                return "utf-8"
            except UnicodeDecodeError:
                pass
        return "latin-1"


def preview_file(
    abs_path: Path,
    lines_per_page: int = LINES_PER_PAGE,
) -> PreviewResult:
    """
    Index page byte offsets for abs_path without truncating large text files.

    Always safe to call — never raises; errors are captured in result.error.
    """
    ext = abs_path.suffix.lower()
    if ext and ext not in VIEWABLE_EXTENSIONS:
        return PreviewResult(
            success=False,
            is_binary=True,
            error=f"This file type ({ext}) cannot be previewed.",
            file_size_bytes=_safe_size(abs_path),
        )

    try:
        file_size = abs_path.stat().st_size
    except OSError as exc:
        return PreviewResult(success=False, error=f"Cannot stat file: {exc}")

    try:
        with abs_path.open("rb") as f:
            sample = f.read(BINARY_DETECT_BYTES)
            if _is_binary(sample):
                return PreviewResult(
                    success=False,
                    is_binary=True,
                    error="This file type cannot be previewed.",
                    file_size_bytes=file_size,
                )

            encoding = _detect_encoding(sample)
            lpp = max(1, lines_per_page)
            page_offsets: list[int] = [0]
            total_lines = 0

            if file_size > 0:
                f.seek(0)
                offset = 0
                lines_seen = 0
                last_byte = b""
                while True:
                    chunk = f.read(_SCAN_CHUNK_BYTES)
                    if not chunk:
                        break
                    last_byte = chunk[-1:]
                    pos = 0
                    while True:
                        nl_idx = chunk.find(b"\n", pos)
                        if nl_idx == -1:
                            break
                        lines_seen += 1
                        next_off = offset + nl_idx + 1
                        if lines_seen % lpp == 0 and next_off < file_size:
                            page_offsets.append(next_off)
                        pos = nl_idx + 1
                    offset += len(chunk)
                if last_byte and last_byte != b"\n":
                    lines_seen += 1
                total_lines = lines_seen
    except OSError as exc:
        return PreviewResult(
            success=False, error=f"Cannot read file: {exc}", file_size_bytes=file_size
        )

    return PreviewResult(
        success=True,
        truncated=False,
        total_lines=total_lines,
        total_pages=max(1, len(page_offsets)),
        pages=[],
        file_size_bytes=file_size,
        encoding=encoding,
        file_path=abs_path,
        lines_per_page=lpp,
        page_offsets=page_offsets,
    )


def read_page(result: PreviewResult, page_idx: int) -> list[tuple[int, str]]:
    """Read and decode a single page of lines from disk using recorded byte offsets."""
    if not result.success:
        return []
    page_idx = max(0, min(result.total_pages - 1, page_idx))
    if result.pages:
        return result.pages[page_idx]
    if result.file_path is None or not result.page_offsets:
        return []

    start_off = result.page_offsets[page_idx]
    if page_idx + 1 < len(result.page_offsets):
        byte_len = min(_MAX_PAGE_READ_BYTES, result.page_offsets[page_idx + 1] - start_off)
    else:
        byte_len = _MAX_PAGE_READ_BYTES

    try:
        with result.file_path.open("rb") as f:
            f.seek(start_off)
            raw = f.read(byte_len)
    except OSError:
        return []

    text = raw.decode(result.encoding, errors="replace")
    lines = text.splitlines()
    start_ln = page_idx * max(1, result.lines_per_page) + 1
    return [(start_ln + i, line) for i, line in enumerate(lines[: result.lines_per_page])]


def page_containing_line(result: PreviewResult, line_number: int) -> int:
    """Return the 0-based page index that contains the given 1-based line."""
    if result.total_pages <= 1:
        return 0
    lpp = max(1, result.lines_per_page)
    return max(0, min(result.total_pages - 1, (max(1, line_number) - 1) // lpp))


def search_in_file(
    result: PreviewResult,
    query: str,
    max_matches: int = 200,
) -> list[tuple[int, str]]:
    """Stream-search the full file on disk and return [(line_number, stripped_text), ...]."""
    if not result.success or not query or result.file_path is None or max_matches <= 0:
        return []

    q_lower = query.lower()
    q_ascii = q_lower.encode("ascii") if q_lower.isascii() else None
    matches: list[tuple[int, str]] = []

    try:
        with result.file_path.open("rb") as f:
            for line_no, raw_line in enumerate(f, 1):
                if q_ascii is not None and q_ascii not in raw_line.lower():
                    continue
                text = raw_line.decode(result.encoding, errors="replace").rstrip("\r\n")
                if q_ascii is None and q_lower not in text.lower():
                    continue
                matches.append((line_no, text.strip()))
                if len(matches) >= max_matches:
                    break
    except OSError:
        return []

    return matches


# ── Helpers ───────────────────────────────────────────────────────────────────


def _is_binary(data: bytes) -> bool:
    """Heuristic binary detection: >10% non-printable bytes → binary."""
    sample = data[:BINARY_DETECT_BYTES]
    if not sample:
        return False
    non_text = sum(1 for b in sample if b < 9 or (13 < b < 32 and b not in (9, 10, 13)))
    return (non_text / len(sample)) > 0.10


def _safe_size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


def human_size(size_bytes: int) -> str:
    """Convert byte count to a human-readable string."""
    for unit in ("B", "KB", "MB", "GB"):
        if size_bytes < 1024:
            return f"{size_bytes:.1f} {unit}"
        size_bytes /= 1024
    return f"{size_bytes:.1f} TB"
