from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ignore import load_ignore_list, parse_ignore_list, sort_cve_ids


class IgnoreListTest(unittest.TestCase):
    def test_parses_ids_comments_and_blank_lines(self):
        text = (
            "# kernel CVEs Ubuntu will not fix\n"
            "\n"
            "CVE-2023-1111\n"
            "  cve-2024-22222   # lower case, with a reason\n"
            "CVE-2023-1111\n"
        )
        ids, invalid = parse_ignore_list(text)
        self.assertEqual(ids, {"CVE-2023-1111", "CVE-2024-22222"})
        self.assertEqual(invalid, [])

    def test_reports_invalid_entries(self):
        ids, invalid = parse_ignore_list("CVE-2023-1111\nCVE-23-1\nlinux\nCVE-2024-2222 CVE-2024-3333\n")
        self.assertEqual(ids, {"CVE-2023-1111"})
        self.assertEqual(invalid, ["CVE-23-1", "linux", "CVE-2024-2222 CVE-2024-3333"])

    def test_load_reads_file_and_raises_when_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ignore-cves.txt"
            path.write_text("CVE-2023-1111\n")
            self.assertEqual(load_ignore_list(path), ({"CVE-2023-1111"}, []))
            with self.assertRaises(OSError):
                load_ignore_list(Path(tmp) / "missing.txt")

    def test_sort_is_numeric(self):
        self.assertEqual(
            sort_cve_ids({"CVE-2024-10000", "CVE-2024-999", "CVE-2023-50000"}),
            ["CVE-2023-50000", "CVE-2024-999", "CVE-2024-10000"],
        )


if __name__ == "__main__":
    unittest.main()
