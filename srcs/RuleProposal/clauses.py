"""Fetch verbatim clause text from BSFuzzer's extracted spec text (data/V5.0/*.txt).

The text files were produced from the Core v5.0 PDFs by BSFuzzer's PDF_txt.py. Each page
break leaves a header block like:

    <chapter title> / 06 December 2016 / Bluetooth SIG Proprietary /
    BLUETOOTH SPECIFICATION Version 5.0 | Vol 3, Part H / <spec title> / page 2311 / Bluetooth(R)

Section headings appear twice: in the table of contents and in the body. find_clause()
returns the *body* section in the requested Part, with its line range and page, and with
header-block lines removed from the text. A clause that cannot be found is an error.
"""

import io
import os
import re

SPEC_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))), "data", "V5.0")

# volume/part -> text file (paths relative to the repo, as used in rule spec.source)
SPEC_FILES = {
    "Vol 3, Part H": "SMP.txt",
    "Vol 3, Part A": "L2CAP.txt",
    "Vol 3, Part F": "ATT.txt",
    "Vol 6, Part A": "LL.txt",
    "Vol 6, Part B": "LL.txt",
    "Vol 6, Part C": "LL.txt",
    "Vol 6, Part D": "LL.txt",
}

_REF_RE = re.compile(r"Vol\.?\s*(\d+)\s*,?\s*Part\s*([A-Z])")
_CLAUSE_RE = re.compile(r"(?:§|�|Section\s+)\s*(\d+(?:\.\d+)*)")
_HEADING_RE = re.compile(r"^(\d+(?:\.\d+)*)\s+([A-Z].*)$")
_PART_RE = re.compile(r"BLUETOOTH SPECIFICATION Version 5\.0 \| (Vol \d+, Part [A-Z])")
_DATE_RE = re.compile(r"^\d{2} [A-Z][a-z]+ \d{4}$")
_PAGE_RE = re.compile(r"^page (\d+)$")


class ClauseError(LookupError):
    pass


def parse_references(text):
    """'Vol 6 Part B §2.2.5 and §4.5.8.2' -> [("Vol 6, Part B", "2.2.5"), ("Vol 6, Part B", "4.5.8.2")]."""
    m = _REF_RE.search(text or "")
    if not m:
        raise ClauseError("no 'Vol N Part X' in reference %r" % text)
    volume_part = "Vol %s, Part %s" % (m.group(1), m.group(2))
    clauses = _CLAUSE_RE.findall(text[m.end():])
    if not clauses:
        raise ClauseError("no clause number in reference %r" % text)
    return [(volume_part, c) for c in clauses]


def _read(name):
    with io.open(os.path.join(SPEC_DIR, name), encoding="utf-8") as fh:
        return fh.read().split("\n")


def _header_blocks(lines):
    """[(first, last, page)] for every page header block (0-based, inclusive)."""
    blocks = []
    for i, line in enumerate(lines):
        if _DATE_RE.match(line.strip()):
            last, page = None, None
            for j in range(i + 1, min(i + 9, len(lines))):
                pm = _PAGE_RE.match(lines[j].strip())
                if pm:
                    page = int(pm.group(1))
                if lines[j].strip().startswith("Bluetooth") and lines[j].strip() != "Bluetooth SIG Proprietary":
                    last = j
                    break
            if last is not None:
                blocks.append((max(i - 1, 0), last, page))
    return blocks


def _is_title(title):
    t = title.rstrip()
    # TOC lines end in dot leaders or a (3-4 digit) page number; real titles may end in a
    # single digit, e.g. "Pairing Phase 2" or "Channel Selection Algorithm #1".
    return len(t) < 100 and ".." not in t and not t.endswith(".") and not re.search(r"\d{3,}$", t)


def _part_at(lines, i):
    for j in range(i, -1, -1):
        m = _PART_RE.search(lines[j])
        if m:
            return m.group(1)
    for j in range(i, len(lines)):               # first page of a Part: header comes after
        m = _PART_RE.search(lines[j])
        if m:
            return m.group(1)
    return None


def _page_at(blocks, i):
    page = None
    for first, last, p in blocks:
        if first <= i <= last:
            return p
        if last < i:
            page = p
    return page


def find_clause(volume_part, clause):
    """Return the body section for ``clause`` in ``volume_part`` (e.g. "Vol 3, Part H", "2.3.4")."""
    if volume_part not in SPEC_FILES:
        raise ClauseError("no extracted spec text for %s" % volume_part)
    name = SPEC_FILES[volume_part]
    lines = _read(name)
    blocks = _header_blocks(lines)
    in_block = set(k for first, last, _ in blocks for k in range(first, last + 1))
    has_parts = any(_PART_RE.search(l) for l in lines)

    # Each Part's table of contents precedes its body, so the LAST matching heading in the
    # requested Part is the body heading (TOC lines with dot leaders/page numbers are
    # already excluded by _is_title).
    start = None
    for i, line in enumerate(lines):
        m = _HEADING_RE.match(line.strip())
        if not (m and m.group(1) == clause and _is_title(m.group(2))):
            continue
        if has_parts and _part_at(lines, i) != volume_part:
            continue
        start = i
    if start is None:
        raise ClauseError("clause %s not found in %s (%s)" % (clause, name, volume_part))

    end = len(lines) - 1
    for i in range(start + 1, len(lines)):
        part = _PART_RE.search(lines[i])
        if part and part.group(1) != volume_part:
            end = i - 1
            break
        m = _HEADING_RE.match(lines[i].strip())
        if m and _is_title(m.group(2)):
            end = i - 1
            break
    while end > start and (not lines[end].strip() or end in in_block):
        end -= 1

    body = [lines[k] for k in range(start, end + 1) if k == start or k not in in_block]
    page = _page_at(blocks, start)
    return {
        "volume_part": volume_part,
        "clause": clause,
        "title": _HEADING_RE.match(lines[start].strip()).group(2).strip(),
        "file": name,
        "start": start + 1,                       # 1-based, inclusive
        "end": end + 1,
        "source": "data/V5.0/%s:L%d-L%d" % (name, start + 1, end + 1),
        "page": page if page is not None else "not determined",
        "text": "\n".join(body),
    }


def normalize(text):
    """Whitespace-insensitive form used for the verbatim-quote check."""
    return " ".join((text or "").split())
