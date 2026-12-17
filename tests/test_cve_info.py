from __future__ import annotations

import json
import tempfile
import unittest
import urllib.error
from email.message import Message
from pathlib import Path

from cve_info import (
    CACHE_TTL_SECONDS,
    CveInfo,
    FETCH_ATTEMPTS,
    build_ssl_context,
    fetch_with_retry,
    lookup_cves,
    parse_cve_json,
    priority_rank,
)


class FakeFetch:
    def __init__(self, fail=()):
        self.calls: list[str] = []
        self.fail = set(fail)

    def __call__(self, cve_id: str) -> CveInfo:
        self.calls.append(cve_id)
        if cve_id in self.fail:
            raise urllib.error.URLError("offline")
        return CveInfo(cve_id, "high", f"Description {cve_id}")


def http_error(code: int, retry_after: str | None = None) -> urllib.error.HTTPError:
    headers = Message()
    if retry_after is not None:
        headers["Retry-After"] = retry_after
    return urllib.error.HTTPError("https://ubuntu.com/x", code, "error", headers, None)


class FlakyFetch:
    """Raises the given errors one after the other, then answers."""

    def __init__(self, errors):
        self.errors = list(errors)
        self.calls = 0

    def __call__(self, cve_id: str) -> CveInfo:
        self.calls += 1
        if self.errors:
            raise self.errors.pop(0)
        return CveInfo(cve_id, "high", "ok")


class FetchWithRetryTest(unittest.TestCase):
    def run_fetch(self, errors):
        fetch, sleeps = FlakyFetch(errors), []
        try:
            result = fetch_with_retry("CVE-1", fetch, sleeps.append)
        except Exception as exc:  # the test looks at the type
            result = exc
        return result, fetch.calls, sleeps

    def test_success_needs_one_call_and_no_pause(self):
        result, calls, sleeps = self.run_fetch([])
        self.assertEqual((result.cve_id, calls, sleeps), ("CVE-1", 1, []))

    def test_retries_busy_server_with_growing_pause(self):
        result, calls, sleeps = self.run_fetch([http_error(429), http_error(503)])
        self.assertEqual((result.priority, calls, sleeps), ("high", 3, [1.0, 2.0]))

    def test_retries_timeout(self):
        result, calls, sleeps = self.run_fetch([TimeoutError("timed out")])
        self.assertEqual((result.priority, calls, sleeps), ("high", 2, [1.0]))

    def test_honours_retry_after_up_to_the_limit(self):
        _, _, sleeps = self.run_fetch([http_error(429, "7"), http_error(429, "600")])
        self.assertEqual(sleeps, [7.0, 30.0])

    def test_ignores_unusable_retry_after(self):
        _, _, sleeps = self.run_fetch([http_error(429, "Wed, 21 Oct 2026 07:28:00 GMT")])
        self.assertEqual(sleeps, [1.0])

    def test_gives_up_after_the_last_attempt(self):
        result, calls, sleeps = self.run_fetch([http_error(429)] * FETCH_ATTEMPTS)
        self.assertIsInstance(result, urllib.error.HTTPError)
        self.assertEqual((calls, len(sleeps)), (FETCH_ATTEMPTS, FETCH_ATTEMPTS - 1))

    def test_unknown_cve_is_not_retried(self):
        result, calls, sleeps = self.run_fetch([http_error(404)])
        self.assertIsInstance(result, urllib.error.HTTPError)
        self.assertEqual((calls, sleeps), (1, []))

    def test_broken_answer_is_not_retried(self):
        result, calls, _ = self.run_fetch([ValueError("no JSON")])
        self.assertIsInstance(result, ValueError)
        self.assertEqual(calls, 1)


class ParseCveJsonTest(unittest.TestCase):
    def test_collapses_description_to_one_line(self):
        info = parse_cve_json(
            "CVE-2024-3094",
            {"priority": "critical", "description": "\nMalicious code was\ndiscovered  in xz.\n"},
        )
        self.assertEqual(info, CveInfo("CVE-2024-3094", "critical", "Malicious code was discovered in xz."))

    def test_falls_back_to_ubuntu_description_and_truncates(self):
        info = parse_cve_json("CVE-1", {"priority": "", "description": "", "ubuntu_description": "x" * 300})
        self.assertIsNone(info.priority)
        self.assertEqual(len(info.description), 200)
        self.assertTrue(info.description.endswith("…"))


class PriorityRankTest(unittest.TestCase):
    def test_order(self):
        ranks = [priority_rank(p) for p in ["critical", "high", "medium", "low", "negligible"]]
        self.assertEqual(ranks, [0, 1, 2, 3, 4])
        self.assertEqual(priority_rank(None), 5)
        self.assertEqual(priority_rank("untriaged"), 5)


class LookupCvesTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.cache = Path(self._tmp.name) / "sub" / "cves.json"

    def tearDown(self):
        self._tmp.cleanup()

    def test_fetches_once_then_uses_cache(self):
        fetch = FakeFetch()
        infos, failed = lookup_cves(["CVE-1", "CVE-2", "CVE-1"], self.cache, fetch, now=1000.0)
        self.assertEqual(sorted(fetch.calls), ["CVE-1", "CVE-2"])
        self.assertEqual(failed, [])
        self.assertEqual(infos["CVE-1"].priority, "high")

        fetch2 = FakeFetch()
        infos2, _ = lookup_cves(["CVE-1"], self.cache, fetch2, now=1000.0 + 60)
        self.assertEqual(fetch2.calls, [])
        self.assertEqual(infos2["CVE-1"], CveInfo("CVE-1", "high", "Description CVE-1"))

    def test_refetches_after_ttl(self):
        lookup_cves(["CVE-1"], self.cache, FakeFetch(), now=1000.0)
        fetch = FakeFetch()
        lookup_cves(["CVE-1"], self.cache, fetch, now=1000.0 + CACHE_TTL_SECONDS + 1)
        self.assertEqual(fetch.calls, ["CVE-1"])

    def test_failures_are_reported_and_not_cached(self):
        fetch = FakeFetch(fail={"CVE-2"})
        infos, failed = lookup_cves(["CVE-1", "CVE-2"], self.cache, fetch, now=1000.0, sleep=lambda s: None)
        self.assertEqual(failed, ["CVE-2"])
        self.assertEqual(fetch.calls.count("CVE-2"), FETCH_ATTEMPTS)
        self.assertEqual(infos["CVE-2"], CveInfo("CVE-2", None, None))
        cached = json.loads(self.cache.read_text())
        self.assertIn("CVE-1", cached)
        self.assertNotIn("CVE-2", cached)

    def test_lookup_retries_a_temporary_failure(self):
        fetch = FlakyFetch([urllib.error.URLError("timed out")])
        infos, failed = lookup_cves(["CVE-1"], self.cache, fetch, now=1000.0, sleep=lambda s: None)
        self.assertEqual(failed, [])
        self.assertEqual(infos["CVE-1"].priority, "high")
        self.assertIn("CVE-1", json.loads(self.cache.read_text()))

    def test_corrupt_cache_is_ignored(self):
        self.cache.parent.mkdir(parents=True)
        self.cache.write_text("{broken")
        infos, failed = lookup_cves(["CVE-1"], self.cache, FakeFetch(), now=1000.0)
        self.assertEqual(failed, [])
        self.assertEqual(infos["CVE-1"].priority, "high")
        self.assertIn("CVE-1", json.loads(self.cache.read_text()))

    def test_unwritable_cache_does_not_crash(self):
        blocker = Path(self._tmp.name) / "file"
        blocker.write_text("not a directory")
        infos, failed = lookup_cves(["CVE-1"], blocker / "cves.json", FakeFetch(), now=1000.0)
        self.assertEqual(infos["CVE-1"].priority, "high")
        self.assertEqual(failed, [])

    def test_empty_input_does_nothing(self):
        fetch = FakeFetch()
        self.assertEqual(lookup_cves([], self.cache, fetch, now=1.0), ({}, []))
        self.assertEqual(fetch.calls, [])


class FakeContext:
    def __init__(self, ca_count: int):
        self.ca_count = ca_count
        self.loaded: list[str] = []

    def cert_store_stats(self):
        return {"x509": self.ca_count, "crl": 0, "x509_ca": self.ca_count}

    def load_verify_locations(self, cafile=None):
        self.loaded.append(cafile)


class BuildSslContextTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.cafile = Path(self._tmp.name) / "cert.pem"
        self.cafile.write_text("dummy")

    def tearDown(self):
        self._tmp.cleanup()

    def test_loads_system_cas_when_python_has_none(self):
        ctx = FakeContext(0)
        self.assertIs(build_ssl_context(self.cafile, factory=lambda: ctx), ctx)
        self.assertEqual(ctx.loaded, [str(self.cafile)])

    def test_keeps_existing_cas(self):
        ctx = FakeContext(120)
        build_ssl_context(self.cafile, factory=lambda: ctx)
        self.assertEqual(ctx.loaded, [])

    def test_missing_fallback_file_is_ignored(self):
        ctx = FakeContext(0)
        build_ssl_context(Path(self._tmp.name) / "missing.pem", factory=lambda: ctx)
        self.assertEqual(ctx.loaded, [])


if __name__ == "__main__":
    unittest.main()
