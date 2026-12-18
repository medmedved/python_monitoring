import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import pandas as pd
import requests

from analysis import analyze_dns, correlate, risk_level, risk_score
from sources import load_vulners, read_events
from main import respond


FOLDER = Path(__file__).resolve().parent
CFG = json.loads((FOLDER / "config.example.json").read_text(encoding="utf-8"))
CFG["cache_path"] = FOLDER / CFG["cache_path"]


class AnalysisTests(unittest.TestCase):
    def test_sliding_minute(self):
        # Между первым и последним запросом ровно 60 секунд.
        start = pd.Timestamp("2026-01-01 10:00:55")
        rows = [("192.0.2.1", start + pd.Timedelta(seconds=s)) for s in (60, 10, 0)]
        result = analyze_dns(rows, 2)[0]
        self.assertEqual(result["peak_60s"], 2)
        self.assertTrue(result["alert"])

    def test_separate_addresses(self):
        time = pd.Timestamp("2026-01-01 12:00:00")
        stats = analyze_dns([("192.0.2.1", time), ("192.0.2.2", time)], 2)
        self.assertFalse(any(row["alert"] for row in stats))

    def test_risk_formula(self):
        self.assertEqual(risk_score(10, 16, 3, CFG), 85)
        self.assertEqual(risk_score(5.3, 1, 1, CFG), 29.5)

    def test_maximum_score(self):
        self.assertEqual(risk_score(10, 300, 75, CFG), 100)

    def test_level_boundaries(self):
        for score, expected in [(29.9, "низкий"), (30, "средний"),
                                (50, "высокий"), (75, "критический")]:
            with self.subTest(score=score):
                self.assertEqual(risk_level(score, CFG["risk_limits"]), expected)

    def test_match_by_cve(self):
        docs, _ = load_vulners(CFG, offline=True)
        hits = {("192.0.2.1", "CVE-2021-28963"): 3}
        row = next(r for r in correlate([], hits, docs, CFG) if r["ip"])
        self.assertEqual(row["bulletin"], "USN-4925-1")
        self.assertEqual(row["alert_count"], 3)
        self.assertTrue(row["matched"])

    def test_unknown_cve(self):
        hits = {("192.0.2.1", "CVE-2000-0001"): 1}
        row = correlate([], hits, [], CFG)[0]
        self.assertIsNone(row["cvss"])
        self.assertFalse(row["matched"])

    def test_reactions(self):
        rows = [{"ip": "192.0.2.1", "cve": None, "risk_score": score,
                 "risk_level": risk_level(score, CFG["risk_limits"])}
                for score in (15, 35, 60, 90)]
        with tempfile.TemporaryDirectory() as folder, self.assertLogs(level="INFO"):
            respond(rows, Path(folder))
            notes = (Path(folder) / "notifications.txt").read_text(encoding="utf-8")
        self.assertEqual(len(notes.splitlines()), 2)
        self.assertEqual(len({row["action"] for row in rows}), 4)
        self.assertIn("имитация блокировки", rows[-1]["action"])

    def test_full_example(self):
        dns, hits, skipped = read_events(FOLDER / "eve.jsonl")
        docs, _ = load_vulners(CFG, offline=True)
        stats = analyze_dns(dns, CFG["dns_limit"])
        threats = correlate(stats, hits, docs, CFG)
        self.assertEqual((len(dns), sum(hits.values()), skipped), (57, 9, 0))
        self.assertEqual(len(threats), 6)
        self.assertTrue(all(row["matched"] for row in threats))
        self.assertEqual([row["risk_score"] for row in threats], [85, 71, 62, 43.5, 33.5, 29.5])


class SourceTests(unittest.TestCase):
    def test_damaged_lines(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "eve.jsonl"
            valid = (FOLDER / "eve.jsonl").read_bytes().splitlines()[0]
            path.write_bytes(b'bad json\n' + valid + b'\n{"event_type":"dns"}\n')
            with self.assertLogs(level="WARNING"):
                dns, _, skipped = read_events(path)
        self.assertEqual((len(dns), skipped), (1, 2))

    def test_missing_log(self):
        with tempfile.TemporaryDirectory() as folder, self.assertLogs(level="WARNING"):
            dns, hits, _ = read_events(Path(folder) / "missing.jsonl")
        self.assertEqual(analyze_dns(dns, 10), [])
        docs, _ = load_vulners(CFG, offline=True)
        self.assertEqual(len(correlate([], hits, docs, CFG)), 2)

    @patch("sources.requests.get", side_effect=requests.Timeout)
    def test_timeout(self, get):
        with self.assertLogs(level="WARNING") as messages:
            docs, source = load_vulners(CFG, offline=False)
        self.assertIn("время ожидания", " ".join(messages.output))
        self.assertEqual((len(docs), source), (3, "vulners.json"))

    @patch("sources.requests.get")
    def test_rate_limit(self, get):
        response = requests.Response()
        response.status_code = 429
        get.return_value = response
        with self.assertLogs(level="WARNING") as messages:
            docs, source = load_vulners(CFG, offline=False)
        self.assertIn("429", " ".join(messages.output))
        self.assertEqual(get.call_count, 1)
        self.assertEqual((len(docs), source), (3, "vulners.json"))

    @patch("sources.requests.get", side_effect=requests.ConnectionError)
    def test_no_connection(self, get):
        with self.assertLogs(level="WARNING"):
            docs, source = load_vulners(CFG, offline=False)
        self.assertEqual((len(docs), source), (3, "vulners.json"))

    @patch("sources.requests.get")
    def test_updated_score(self, get):
        code = CFG["bulletin_ids"][0]
        docs = {code: {"id": code, "cvss": {"score": 6.2}}}
        get.return_value.json.return_value = {"data": {"documents": docs}}
        items, source = load_vulners(dict(CFG, bulletin_ids=[code]), offline=False)
        self.assertEqual(source, "Vulners API")
        self.assertEqual(items[0]["cvss"], 6.2)
        self.assertFalse(items[0]["alert"])


if __name__ == "__main__":
    unittest.main()
