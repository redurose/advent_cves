#!/usr/bin/env python3
"""Refresh the Advent calendar from CISA KEV, NVD, and FIRST EPSS."""

from __future__ import annotations

import json
import re
import sys
import time
from copy import deepcopy
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]
HISTORICAL_PATH = ROOT / "data" / "historical.json"
CALENDAR_DIR = ROOT / "data" / "calendar"
PUBLIC_DATA_PATH = ROOT / "site" / "data" / "calendar.json"
KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")
MAX_RESPONSE_BYTES = 20 * 1024 * 1024
LONDON = ZoneInfo("Europe/London")
EXPECTED_ERRORS = (HTTPError, URLError, TimeoutError, ValueError, KeyError)

RECENT_PER_DAY = 2
HISTORICAL_PER_DAY = 1
MAX_CVES_PER_DAY = 6
RECENT_WINDOW_DAYS = 90
CANDIDATE_LIMIT = 150
NVD_BATCH = 25
# Newly added KEV entries have few references yet, so favour what is fresh on the day.
FRESHNESS_BONUS_DAYS = {3: 3.0, 7: 2.0, 14: 1.0}
NVD_DELAY_SECONDS = 7
EPSS_BATCH = 50

# Impact heuristics: no single public source measures "big" or "widely discussed",
# so combine exploitation likelihood, severity, ransomware use, reach and coverage.
WIDELY_DEPLOYED = re.compile(
    r"\b(microsoft|windows|exchange|cisco|fortinet|palo alto|ivanti|citrix|f5|vmware|apache|linux|"
    r"php|google|chrome|android|apple|ios|macos|atlassian|oracle|sonicwall|juniper|openssl|openssh|"
    r"adobe|mozilla|firefox|wordpress|whatsapp|progress|veeam|sap|samsung|qualcomm)\b",
    re.IGNORECASE,
)
UNAUTHENTICATED = re.compile(r"\bunauthenticated\b|without authentication", re.IGNORECASE)
CODE_EXECUTION = re.compile(
    r"remote code execution|arbitrary code|arbitrary command|command injection|code execution",
    re.IGNORECASE,
)
AUTH_BYPASS = re.compile(r"authentication bypass|bypass authentication|authentication is bypassed", re.IGNORECASE)


def get_json(url: str, params: dict[str, str] | None = None) -> dict:
    if params:
        url = f"{url}?{urlencode(params)}"
    request = Request(
        url,
        headers={
            "User-Agent": "cve-advent-calendar/1.0 (public data; no API key)",
            "Accept": "application/json",
        },
    )
    for attempt in range(3):
        try:
            with urlopen(request, timeout=25) as response:
                body = response.read(MAX_RESPONSE_BYTES + 1)
            if len(body) > MAX_RESPONSE_BYTES:
                raise ValueError(f"Response from {url} exceeded the size limit")
            return json.loads(body)
        except HTTPError as exc:
            if exc.code not in (429, 500, 502, 503, 504) or attempt == 2:
                raise
        except (URLError, TimeoutError):
            if attempt == 2:
                raise
        time.sleep(2**attempt)
    raise RuntimeError(f"Could not fetch {url}")


def load_json(path: Path, default):
    if not path.exists():
        return default
    with path.open(encoding="utf-8") as file:
        return json.load(file)


def release_day(now: datetime) -> int:
    local_now = now.astimezone(LONDON)
    return local_now.day if local_now.month == 12 else 0


def normalise_calendar(raw: dict) -> dict:
    """Upgrade the original one-CVE-per-day layout (``entries``) to ``days``."""
    if "days" in raw or "entries" not in raw:
        return raw
    days = []
    for legacy in sorted(raw["entries"], key=lambda item: item["day"]):
        cve = {key: value for key, value in legacy.items() if key != "day"}
        days.append({"day": legacy["day"], "cves": [cve]})
    return {"year": raw["year"], "generated_at": raw.get("generated_at"), "days": days}


def flatten(days: list[dict]) -> list[dict]:
    return [cve for day in days for cve in day["cves"]]


def validate_cve(cve: dict, seen_ids: set[str]) -> None:
    cve_id = cve.get("cve_id")
    if not isinstance(cve_id, str) or not CVE_PATTERN.fullmatch(cve_id) or cve_id in seen_ids:
        raise ValueError(f"Invalid or duplicate CVE ID: {cve_id}")
    if cve.get("category") not in ("recent", "historical"):
        raise ValueError(f"Invalid category for {cve_id}")
    for field in ("title", "summary", "lesson", "affected_product"):
        if not isinstance(cve.get(field), str) or not cve[field].strip():
            raise ValueError(f"Missing {field} for {cve_id}")
    sources = cve.get("sources")
    if not isinstance(sources, list) or not sources or any(
        not isinstance(source, str) or not source.startswith("https://") for source in sources
    ):
        raise ValueError(f"Invalid sources for {cve_id}")
    published = cve.get("published_date")
    if published is not None:
        try:
            published_date = date.fromisoformat(published)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid published date for {cve_id}") from exc
        if published_date > datetime.now(LONDON).date():
            raise ValueError(f"Future published date for {cve_id}")
    seen_ids.add(cve_id)


def validate_calendar(calendar: dict) -> None:
    if not isinstance(calendar.get("year"), int) or not isinstance(calendar.get("days"), list):
        raise ValueError("Calendar must contain an integer year and a days list")
    seen_days: set[int] = set()
    seen_ids: set[str] = set()
    for entry in calendar["days"]:
        day = entry.get("day")
        if not isinstance(day, int) or not 1 <= day <= 24 or day in seen_days:
            raise ValueError(f"Invalid or duplicate calendar day: {day}")
        cves = entry.get("cves")
        if not isinstance(cves, list) or not 1 <= len(cves) <= MAX_CVES_PER_DAY:
            raise ValueError(f"Day {day} must list between 1 and {MAX_CVES_PER_DAY} CVEs")
        for cve in cves:
            validate_cve(cve, seen_ids)
        seen_days.add(day)
    if calendar["days"] and not any(cve["category"] == "recent" for cve in flatten(calendar["days"])):
        raise ValueError("Calendar must include at least one recent CVE")


def public_calendar(calendar: dict, today: int) -> dict:
    return {
        "year": calendar["year"],
        "generated_at": calendar["generated_at"],
        "days": [day for day in calendar["days"] if day["day"] <= today],
    }


def update_kev_status(entries: list[dict], kev: list[dict]) -> None:
    kev_by_id = {item["cveID"]: item for item in kev if isinstance(item.get("cveID"), str)}
    for entry in entries:
        record = kev_by_id.get(entry["cve_id"])
        entry["in_cisa_kev"] = record is not None
        entry["kev_date_added"] = record.get("dateAdded") if record else None
        entry["ransomware_use"] = True if record and record.get("knownRansomwareCampaignUse") == "Known" else None
        if record and entry["category"] == "recent" and not entry.get("editorial_reviewed") and record.get("vulnerabilityName"):
            entry["title"] = record["vulnerabilityName"]


def score_impact(
    *,
    text: str,
    ransomware: bool,
    cvss: float | None,
    epss_percentile: float | None,
    references: int | None,
) -> tuple[float, list[str]]:
    score = 0.0
    reasons: list[str] = []
    if ransomware:
        score += 2.5
        reasons.append("Used in known ransomware campaigns")
    if epss_percentile is not None:
        score += 4 * epss_percentile
        if epss_percentile >= 0.9:
            reasons.append(f"EPSS exploitation likelihood in the top {max(1, round((1 - epss_percentile) * 100))}% of CVEs")
    if cvss is not None:
        if cvss >= 9:
            score += 2
            reasons.append(f"Critical severity (CVSS {cvss})")
        elif cvss >= 7:
            score += 1
            reasons.append(f"High severity (CVSS {cvss})")
    if AUTH_BYPASS.search(text):
        score += 1.5
        reasons.append("Bypasses authentication")
    elif UNAUTHENTICATED.search(text):
        score += 1
        reasons.append("Exploitable without authentication")
    if CODE_EXECUTION.search(text):
        score += 1.5
        reasons.append("Enables remote code execution")
    if references:
        score += min(references / 10, 2)
        if references >= 10:
            reasons.append(f"Widely referenced ({references} references)")
    if WIDELY_DEPLOYED.search(text):
        score += 1
        reasons.append("Widely deployed product")
    return score, reasons


def candidate_score(item: dict, signal: dict | None, as_of: date | None = None) -> float:
    signal = signal or {}
    score = score_impact(
        text=" ".join(str(item.get(key, "")) for key in ("vendorProject", "product", "shortDescription")),
        ransomware=item.get("knownRansomwareCampaignUse") == "Known",
        cvss=signal.get("cvss_score"),
        epss_percentile=signal.get("epss_percentile"),
        references=signal.get("references_count"),
    )[0]
    if as_of is not None:
        age = (as_of - date.fromisoformat(item["dateAdded"])).days
        score += next((bonus for limit, bonus in FRESHNESS_BONUS_DAYS.items() if age <= limit), 0)
    return score


def score_entry(entry: dict) -> None:
    score, reasons = score_impact(
        text=f"{entry['affected_product']} {entry['summary']}",
        ransomware=entry.get("ransomware_use") is True,
        cvss=entry.get("cvss_score"),
        epss_percentile=entry.get("epss_percentile"),
        references=entry.get("references_count"),
    )
    if entry.get("in_cisa_kev"):
        reasons.insert(0, "Known exploited (CISA KEV)")
    if entry["category"] == "historical":
        reasons.insert(0, "Landmark vulnerability from the archives")
    entry["impact_score"] = round(score, 2)
    entry["impact_reasons"] = reasons


def apply_signals(entry: dict, signal: dict | None) -> None:
    if not signal:
        return
    entry.setdefault("references_count", None)
    if signal.get("summary"):
        entry["summary"] = signal["summary"]
    for key in ("published_date", "cvss_score", "cvss_version", "epss_score", "epss_percentile", "references_count"):
        if signal.get(key) is not None:
            entry[key] = signal[key]


def order_cves(cves: list[dict]) -> list[dict]:
    return sorted(
        cves,
        key=lambda cve: (cve["category"] != "recent", -(cve.get("impact_score") or 0), cve["cve_id"]),
    )


def is_candidate(item: dict) -> bool:
    return (
        isinstance(item.get("cveID"), str)
        and CVE_PATTERN.fullmatch(item["cveID"]) is not None
        and isinstance(item.get("dateAdded"), str)
    )


def count_category(day: dict | None, category: str) -> int:
    return sum(cve["category"] == category for cve in day["cves"]) if day else 0


def candidate_pool(calendar: dict, kev: list[dict], today: int, limit: int = CANDIDATE_LIMIT) -> list[dict]:
    """KEV additions worth enriching before ranking, pre-ranked by KEV-only signals."""
    last = min(today, 24)
    present = {day["day"]: day for day in calendar["days"]}
    missing = [day for day in range(1, last + 1) if count_category(present.get(day), "recent") < RECENT_PER_DAY]
    if not missing:
        return []
    used = {cve["cve_id"] for cve in flatten(calendar["days"])}
    year = calendar["year"]
    start = (date(year, 12, missing[0]) - timedelta(days=RECENT_WINDOW_DAYS)).isoformat()
    end = date(year, 12, last).isoformat()
    pool = [
        item for item in kev
        if is_candidate(item) and start <= item["dateAdded"] <= end and item["cveID"] not in used
    ]
    pool.sort(key=lambda item: (-candidate_score(item, None), item["cveID"]))
    return pool[:limit]


def recent_entry(item: dict, signal: dict | None, retrospective: bool) -> dict:
    vendor = item.get("vendorProject", "Unknown vendor")
    product = item.get("product", "product")
    entry = {
        "cve_id": item["cveID"],
        "category": "recent",
        "title": f"{item.get('vendorProject', 'Featured')} {item.get('product', 'vulnerability')}",
        "summary": item.get("shortDescription", "").strip()
        or "See the linked CISA KEV and NVD records for details.",
        "lesson": item.get("requiredAction", "").strip()
        or "Apply the vendor's remediation and verify affected assets are updated.",
        "affected_product": f"{vendor} {product}",
        "published_date": None,
        "cvss_score": None,
        "cvss_version": None,
        "epss_score": None,
        "in_cisa_kev": True,
        "kev_date_added": item["dateAdded"],
        "sources": [
            f"https://nvd.nist.gov/vuln/detail/{item['cveID']}",
            f"https://www.cve.org/CVERecord?id={item['cveID']}",
            "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        ],
        "editorial_reviewed": False,
        "retrospectively_curated": retrospective,
    }
    apply_signals(entry, signal)
    return entry


def historical_entry(selected: dict, kev_record: dict | None, retrospective: bool) -> dict:
    return {
        **selected,
        "category": "historical",
        "published_date": None,
        "cvss_score": None,
        "cvss_version": None,
        "epss_score": None,
        "in_cisa_kev": kev_record is not None,
        "kev_date_added": kev_record.get("dateAdded") if kev_record else None,
        "sources": [
            f"https://nvd.nist.gov/vuln/detail/{selected['cve_id']}",
            f"https://www.cve.org/CVERecord?id={selected['cve_id']}",
        ],
        "editorial_reviewed": True,
        "retrospectively_curated": retrospective,
    }


def select_days(
    existing: dict,
    kev: list[dict],
    historical: list[dict],
    today: int,
    signals: dict[str, dict] | None = None,
) -> list[dict]:
    """Top up each released day to RECENT_PER_DAY + HISTORICAL_PER_DAY CVEs.

    Recent CVEs are ranked by impact among KEV additions known on that day, so a day
    never features a vulnerability that was only added to KEV later.
    """
    signals = signals or {}
    year = existing["year"]
    days = {day["day"]: deepcopy(day) for day in existing["days"]}
    used_ids = {cve["cve_id"] for cve in flatten(list(days.values()))}
    kev_by_id = {item["cveID"]: item for item in kev if isinstance(item.get("cveID"), str)}
    archive = [item for item in historical if item["cve_id"] not in used_ids]
    candidates = [item for item in kev if is_candidate(item)]

    for day_number in range(1, min(today, 24) + 1):
        day = days.setdefault(day_number, {"day": day_number, "cves": []})
        retrospective = day_number < today
        day_date = date(year, 12, day_number)
        window = (day_date - timedelta(days=RECENT_WINDOW_DAYS)).isoformat()

        def take_recent(count: int) -> None:
            eligible = sorted(
                (
                    item for item in candidates
                    if window <= item["dateAdded"] <= day_date.isoformat() and item["cveID"] not in used_ids
                ),
                key=lambda item: (-candidate_score(item, signals.get(item["cveID"]), day_date), item["cveID"]),
            )
            for item in eligible[:max(count, 0)]:
                used_ids.add(item["cveID"])
                day["cves"].append(recent_entry(item, signals.get(item["cveID"]), retrospective))

        take_recent(RECENT_PER_DAY - count_category(day, "recent"))
        while archive and count_category(day, "historical") < HISTORICAL_PER_DAY:
            selected = archive.pop(0)
            used_ids.add(selected["cve_id"])
            day["cves"].append(historical_entry(selected, kev_by_id.get(selected["cve_id"]), retrospective))
        take_recent(RECENT_PER_DAY + HISTORICAL_PER_DAY - len(day["cves"]))
        if not day["cves"]:
            raise ValueError(f"No unused eligible CVEs remain for day {day_number}")

    result = sorted(days.values(), key=lambda day: day["day"])
    if result and not any(cve["category"] == "recent" for cve in flatten(result)):
        raise ValueError("At least one eligible recent CVE is required for a non-empty calendar")
    return result


def fetch_signals(ids: list[str]) -> dict[str, dict]:
    """Gather NVD and EPSS data; failures leave fields unknown rather than invented."""
    ids = list(dict.fromkeys(ids))
    signals: dict[str, dict] = {cve_id: {} for cve_id in ids}
    for start in range(0, len(ids), NVD_BATCH):
        if start:
            time.sleep(NVD_DELAY_SECONDS)
        chunk = ids[start:start + NVD_BATCH]
        try:
            data = get_json(NVD_URL, {"cveIds": ",".join(chunk)})
        except EXPECTED_ERRORS as exc:
            print(f"Warning: NVD enrichment unavailable; retaining source metadata: {exc}", file=sys.stderr)
            continue
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            if cve.get("id") in signals:
                signals[cve["id"]].update(parse_nvd(cve))
    for start in range(0, len(ids), EPSS_BATCH):
        chunk = ids[start:start + EPSS_BATCH]
        try:
            data = get_json(EPSS_URL, {"cve": ",".join(chunk)})
        except EXPECTED_ERRORS as exc:
            print(f"Warning: EPSS enrichment unavailable; scores will remain unknown: {exc}", file=sys.stderr)
            continue
        for item in data.get("data", []):
            if item.get("cve") in signals:
                try:
                    signals[item["cve"]]["epss_score"] = float(item["epss"])
                    signals[item["cve"]]["epss_percentile"] = float(item["percentile"])
                except (KeyError, TypeError, ValueError):
                    continue
    return signals


def parse_nvd(cve: dict) -> dict:
    parsed: dict = {"references_count": len(cve.get("references", []))}
    description = next((item["value"] for item in cve.get("descriptions", []) if item.get("lang") == "en"), None)
    if description:
        parsed["summary"] = description
    published = cve.get("published", "")[:10]
    if published:
        parsed["published_date"] = published
    for metric_name in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        metrics = cve.get("metrics", {}).get(metric_name, [])
        if metrics:
            data = metrics[0].get("cvssData", {})
            parsed["cvss_score"] = data.get("baseScore")
            parsed["cvss_version"] = data.get("version")
            break
    return parsed


def enrich_missing(entries: list[dict]) -> None:
    pending = [entry for entry in entries if entry.get("impact_score") is None or "references_count" not in entry]
    signals = fetch_signals([entry["cve_id"] for entry in pending]) if pending else {}
    for entry in pending:
        apply_signals(entry, signals.get(entry["cve_id"]))
    for entry in pending:
        score_entry(entry)


def main() -> int:
    now = datetime.now(timezone.utc)
    today = release_day(now)
    year = now.astimezone(LONDON).year
    CALENDAR_DIR.mkdir(parents=True, exist_ok=True)
    calendar_path = CALENDAR_DIR / f"{year}.json"
    calendar = normalise_calendar(load_json(calendar_path, {"year": year, "generated_at": None, "days": []}))
    validate_calendar(calendar)

    kev_data = get_json(KEV_URL)
    vulnerabilities = kev_data.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise ValueError("CISA KEV response has no vulnerabilities list")
    historical = load_json(HISTORICAL_PATH, [])
    pool = candidate_pool(calendar, vulnerabilities, today)
    signals = fetch_signals([item["cveID"] for item in pool])
    days = select_days(calendar, vulnerabilities, historical, today, signals)
    entries = flatten(days)
    update_kev_status(entries, vulnerabilities)
    enrich_missing(entries)
    for day in days:
        day["cves"] = order_cves(day["cves"])
    build_timestamp = now.isoformat(timespec="seconds").replace("+00:00", "Z")
    calendar_changed = days != calendar["days"]
    updated = {
        "year": year,
        "generated_at": build_timestamp if calendar_changed or not calendar["generated_at"] else calendar["generated_at"],
        "days": days,
    }
    validate_calendar(updated)
    calendar_path.write_text(json.dumps(updated, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    PUBLIC_DATA_PATH.parent.mkdir(parents=True, exist_ok=True)
    public = public_calendar(updated, today)
    public["generated_at"] = build_timestamp
    PUBLIC_DATA_PATH.write_text(json.dumps(public, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Built {len(entries)} CVEs across {len(days)} days; {today} doors are released.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except EXPECTED_ERRORS as exc:
        print(f"Calendar build failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
