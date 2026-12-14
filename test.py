"""Smoke-test public CVE data sources. No API keys required."""
import json
import sys
from datetime import date, timedelta
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"


def get_json(url, params=None):
    if params:
        url += "?" + urlencode(params)
    request = Request(url, headers={"User-Agent": "cve-advent-source-check/0.1", "Accept": "application/json"})
    with urlopen(request, timeout=25) as response:
        return json.load(response)


def check_kev():
    data = get_json(KEV_URL)
    entries = data["vulnerabilities"]
    cutoff = (date.today() - timedelta(days=30)).isoformat()
    recent = sorted((v for v in entries if v["dateAdded"] >= cutoff), key=lambda v: v["dateAdded"], reverse=True)
    print(f"CISA KEV: {len(entries)} total; {len(recent)} added in last 30 days")
    for v in recent[:3]:
        print(f"  {v['dateAdded']} {v['cveID']}: {v['vendorProject']} / {v['product']}")
    return recent[0]["cveID"] if recent else "CVE-2021-44228"


def check_nvd(cve_id):
    data = get_json(NVD_URL, {"cveIds": cve_id})
    records = data.get("vulnerabilities", [])
    if not records:
        print(f"NVD: no record for {cve_id}")
        return
    record = records[0]["cve"]
    english = next((d["value"] for d in record.get("descriptions", []) if d.get("lang") == "en"), "No English description")
    metrics = record.get("metrics", {})
    score = None
    for version in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(version):
            score = metrics[version][0].get("cvssData", {}).get("baseScore")
            break
    print(f"NVD: {record['id']} | published: {record.get('published')} | CVSS: {score}")
    print(f"  {english[:240]}")


def check_epss(cve_ids):
    data = get_json(EPSS_URL, {"cve": ",".join(cve_ids)})
    rows = data.get("data", [])
    print(f"FIRST EPSS: {len(rows)} records")
    for row in rows:
        print(f"  {row['cve']} | EPSS: {row['epss']} | percentile: {row['percentile']} | date: {row['date']}")


def main():
    errors = 0
    selected = "CVE-2021-44228"
    try:
        selected = check_kev()
    except (HTTPError, URLError, TimeoutError, ValueError, KeyError) as exc:
        print(f"CISA KEV FAILED: {exc}", file=sys.stderr)
        errors += 1
    try:
        check_nvd(selected)
    except (HTTPError, URLError, TimeoutError, ValueError, KeyError) as exc:
        print(f"NVD FAILED: {exc}", file=sys.stderr)
        errors += 1
    try:
        check_epss(list(dict.fromkeys([selected, "CVE-2014-0160", "CVE-2021-44228"])))
    except (HTTPError, URLError, TimeoutError, ValueError, KeyError) as exc:
        print(f"FIRST EPSS FAILED: {exc}", file=sys.stderr)
        errors += 1
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())

