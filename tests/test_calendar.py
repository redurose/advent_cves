import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import build_calendar


def sample_entry(cve_id="CVE-2024-12345", category="recent"):
    return {
        "cve_id": cve_id,
        "category": category,
        "title": "Test vulnerability",
        "summary": "A sourced description.",
        "lesson": "Apply vendor updates.",
        "affected_product": "Example product",
        "published_date": None,
        "cvss_score": None,
        "cvss_version": None,
        "epss_score": None,
        "in_cisa_kev": False,
        "sources": ["https://nvd.nist.gov/vuln/detail/CVE-2024-12345"],
    }


def sample_day(day=1, *cves):
    return {"day": day, "cves": list(cves) or [sample_entry()]}


def kev_item(cve_id, date_added, vendor="Example", product="Product", **extra):
    return {"cveID": cve_id, "dateAdded": date_added, "vendorProject": vendor, "product": product, **extra}


def archive_item(cve_id):
    return {
        "cve_id": cve_id,
        "title": "Classic",
        "affected_product": "Example",
        "summary": "A sourced description.",
        "lesson": "Apply vendor updates.",
    }


class CalendarTests(unittest.TestCase):
    def test_duplicate_cve_ids_are_rejected(self):
        calendar = {"year": 2026, "days": [sample_day(1), sample_day(2)]}
        with self.assertRaisesRegex(ValueError, "duplicate CVE ID"):
            build_calendar.validate_calendar(calendar)

    def test_invalid_days_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "Invalid or duplicate calendar day"):
            build_calendar.validate_calendar({"year": 2026, "days": [sample_day(25)]})

    def test_future_publication_dates_are_rejected(self):
        entry = sample_entry()
        entry["published_date"] = "9999-12-31"
        with self.assertRaisesRegex(ValueError, "Future published date"):
            build_calendar.validate_calendar({"year": 2026, "days": [sample_day(1, entry)]})

    def test_unknown_scores_are_valid(self):
        build_calendar.validate_calendar({"year": 2026, "days": [sample_day()]})

    def test_calendar_requires_a_recent_cve(self):
        day = sample_day(1, sample_entry(category="historical"))
        with self.assertRaisesRegex(ValueError, "at least one recent CVE"):
            build_calendar.validate_calendar({"year": 2026, "days": [day]})

    def test_a_day_may_list_several_cves_but_not_none(self):
        day = sample_day(1, sample_entry(), sample_entry("CVE-2024-12346", "historical"))
        build_calendar.validate_calendar({"year": 2026, "days": [day]})
        with self.assertRaisesRegex(ValueError, "between 1 and"):
            build_calendar.validate_calendar({"year": 2026, "days": [{"day": 1, "cves": []}]})

    def test_legacy_single_entry_calendar_is_migrated(self):
        legacy_entry = {**sample_entry(), "day": 3}
        upgraded = build_calendar.normalise_calendar({"year": 2026, "generated_at": None, "entries": [legacy_entry]})
        self.assertEqual(upgraded["days"][0]["day"], 3)
        self.assertNotIn("day", upgraded["days"][0]["cves"][0])

    def test_public_calendar_omits_future_days(self):
        calendar = {
            "year": 2026,
            "generated_at": "2026-12-01T09:00:00Z",
            "days": [sample_day(1), sample_day(2, sample_entry("CVE-2024-12346"))],
        }
        self.assertEqual([day["day"] for day in build_calendar.public_calendar(calendar, 1)["days"]], [1])

    def test_kev_status_uses_current_catalog(self):
        entry = sample_entry()
        record = kev_item(entry["cve_id"], "2026-12-01", knownRansomwareCampaignUse="Known", vulnerabilityName="Example Path Traversal Vulnerability")
        build_calendar.update_kev_status([entry], [record])
        self.assertTrue(entry["in_cisa_kev"])
        self.assertEqual(entry["kev_date_added"], "2026-12-01")
        self.assertTrue(entry["ransomware_use"])
        self.assertEqual(entry["title"], "Example Path Traversal Vulnerability")

    def test_release_day_uses_london_date(self):
        before_london_midnight = datetime(2026, 12, 13, 23, 30, tzinfo=timezone.utc)
        self.assertEqual(build_calendar.release_day(before_london_midnight), 13)


class SelectionTests(unittest.TestCase):
    def select(self, kev, historical, today, existing=None, signals=None):
        return build_calendar.select_days(
            existing or {"year": 2026, "days": []}, kev, historical, today, signals
        )

    def test_each_day_gets_two_recent_and_one_historical(self):
        kev = [kev_item(f"CVE-2026-{n}", "2026-11-30") for n in range(1000, 1004)]
        days = self.select(kev, [archive_item("CVE-2014-0160"), archive_item("CVE-2017-0144")], today=2)
        for day in days:
            self.assertEqual(
                sorted(cve["category"] for cve in day["cves"]), ["historical", "recent", "recent"]
            )

    def test_highest_impact_candidates_win_over_older_ones(self):
        kev = [
            kev_item("CVE-2026-1001", "2026-11-01"),
            kev_item("CVE-2026-1002", "2026-11-20"),
            kev_item("CVE-2026-1003", "2026-11-25"),
        ]
        signals = {
            "CVE-2026-1003": {"epss_percentile": 0.999, "cvss_score": 9.8, "references_count": 20},
            "CVE-2026-1002": {"epss_percentile": 0.95, "cvss_score": 9.0},
        }
        days = self.select(kev, [archive_item("CVE-2014-0160")], today=1, signals=signals)
        recent = [cve["cve_id"] for cve in days[0]["cves"] if cve["category"] == "recent"]
        self.assertEqual(sorted(recent), ["CVE-2026-1002", "CVE-2026-1003"])

    def test_candidates_added_after_a_day_are_not_featured_on_it(self):
        kev = [kev_item("CVE-2026-1001", "2026-11-20"), kev_item("CVE-2026-1002", "2026-12-05")]
        archive = [archive_item(f"CVE-2014-{n}") for n in range(1000, 1005)]
        days = self.select(kev, archive, today=5, signals={"CVE-2026-1002": {"epss_percentile": 1}})
        day_two = next(day for day in days if day["day"] == 2)
        self.assertNotIn("CVE-2026-1002", [cve["cve_id"] for cve in day_two["cves"]])

    def test_existing_cves_are_kept_and_days_topped_up(self):
        existing = {"year": 2026, "days": [sample_day(1, sample_entry("CVE-2026-1001"))]}
        kev = [kev_item("CVE-2026-1002", "2026-11-30"), kev_item("CVE-2026-1003", "2026-11-30")]
        days = self.select(kev, [archive_item("CVE-2014-0160")], today=1, existing=existing)
        ids = [cve["cve_id"] for cve in days[0]["cves"]]
        self.assertEqual(ids[0], "CVE-2026-1001")
        self.assertEqual(len(ids), 3)

    def test_fresh_high_impact_cve_can_headline_the_day_it_was_added(self):
        kev = [kev_item(f"CVE-2026-{n}", "2026-10-20") for n in range(2000, 2003)]
        kev.append(kev_item("CVE-2026-3000", "2026-12-01"))
        signals = {f"CVE-2026-{n}": {"epss_percentile": 0.995, "cvss_score": 9.8, "references_count": 10} for n in range(2000, 2003)}
        signals["CVE-2026-3000"] = {"epss_percentile": 0.99, "cvss_score": 8.1, "references_count": 2}
        days = self.select(kev, [archive_item("CVE-2014-0160")], today=1, signals=signals)
        self.assertIn("CVE-2026-3000", [cve["cve_id"] for cve in days[0]["cves"]])

    def test_no_recent_candidates_cannot_produce_historical_only_calendar(self):
        with self.assertRaisesRegex(ValueError, "eligible recent CVE"):
            self.select([], [archive_item("CVE-2014-0160")], today=1)

    def test_candidate_pool_skips_used_and_out_of_window_entries(self):
        calendar = {"year": 2026, "days": [sample_day(1, sample_entry("CVE-2026-1001"))]}
        kev = [
            kev_item("CVE-2026-1001", "2026-11-30"),
            kev_item("CVE-2026-1002", "2026-11-30"),
            kev_item("CVE-2025-1003", "2025-01-01"),
        ]
        pool = build_calendar.candidate_pool(calendar, kev, today=1)
        self.assertEqual([item["cveID"] for item in pool], ["CVE-2026-1002"])


class ImpactScoreTests(unittest.TestCase):
    def test_exploited_critical_unauthenticated_rce_outranks_minor_issue(self):
        big, big_reasons = build_calendar.score_impact(
            text="Microsoft IIS unauthenticated remote code execution",
            ransomware=False, cvss=9.8, epss_percentile=0.99, references=20,
        )
        small, _ = build_calendar.score_impact(
            text="Example local file permission issue", ransomware=False, cvss=5.0, epss_percentile=0.2, references=1,
        )
        self.assertGreater(big, small)
        self.assertIn("Enables remote code execution", big_reasons)

    def test_missing_signals_score_without_error(self):
        score, reasons = build_calendar.score_impact(
            text="", ransomware=False, cvss=None, epss_percentile=None, references=None
        )
        self.assertEqual((score, reasons), (0.0, []))


if __name__ == "__main__":
    unittest.main()
