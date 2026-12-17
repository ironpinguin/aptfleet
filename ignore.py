"""Read the CVE ignore list: open vulnerabilities the admin has accepted."""
from __future__ import annotations

import re
from pathlib import Path

_CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def parse_ignore_list(text: str) -> tuple[set[str], list[str]]:
    """One CVE ID per line; `#` starts a comment. Returns the IDs and the invalid entries."""
    ids: set[str] = set()
    invalid: list[str] = []
    for line in text.splitlines():
        entry = line.split("#", 1)[0].strip()
        if not entry:
            continue
        if _CVE_ID.fullmatch(entry):
            ids.add(entry.upper())
        else:
            invalid.append(entry)
    return ids, invalid


def load_ignore_list(path: Path) -> tuple[set[str], list[str]]:
    """Raises OSError if the file cannot be read."""
    return parse_ignore_list(Path(path).read_text(encoding="utf-8"))


def sort_cve_ids(cve_ids) -> list[str]:
    """By year, then by number (CVE-2024-999 before CVE-2024-10000)."""
    def key(cve_id: str) -> tuple[int, int]:
        _, year, number = cve_id.split("-")
        return int(year), int(number)

    return sorted(cve_ids, key=key)
