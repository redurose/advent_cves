# CVE Advent Calendar: Hybrid Design Specification

## Goal
Build a public, read-only, Christmas-themed security awareness site featuring 24 CVEs, one revealed each day from 1 to 24 December. Mix recent noteworthy vulnerabilities with historically significant ones. All content comes from public sources. No API keys, accounts, database, or paid services are required for the MVP.

## Stack
- Python 3.12 for ingestion, selection, validation, and static JSON generation.
- Static HTML, CSS, and vanilla JavaScript for the website; no build framework required.
- GitHub Actions for scheduled data updates; GitHub Pages for static hosting.
- `requests` (or Python standard library) for HTTP; `pytest` for tests.
- Commit a curated historical seed file and generated daily entries to the repository.

## Public data sources
1. CISA Known Exploited Vulnerabilities (KEV) catalog, JSON: https://www.cisa.gov/resources-tools/resources/kev-catalog ; public GitHub mirror: https://github.com/cisagov/kev-data/blob/main/known_exploited_vulnerabilities.json . Use `dateAdded` for recent-candidate eligibility and exploitation status.
2. NVD CVE API 2.0: https://nvd.nist.gov/developers/vulnerabilities . Query individual CVE IDs for CVSS, descriptions, references and publication date. API key is optional, but unauthenticated rate limits apply. Cache responses and avoid querying the full catalog every run.
3. FIRST EPSS API: https://www.first.org/epss/data.html . Enrich selected CVEs with EPSS scores. No key required for small-batch lookup.
4. CVE Program record pages: https://www.cve.org/ . Link to authoritative CVE records when available.
5. Historical seed list: human-curated CVE IDs with editorial notes and source links. Do not invent historical descriptions or impact claims.

## Editorial model
- Each day lists 3 CVEs: 2 recent and 1 historical (configurable via `RECENT_PER_DAY` / `HISTORICAL_PER_DAY`), 72 in total. The first CVE listed is the day's headline.
- Historical entries come from a version-controlled `data/historical.json` list reviewed before publishing. Include classics such as Heartbleed (CVE-2014-0160) and Log4Shell (CVE-2021-44228), after checking descriptions against primary sources. At least 24 are needed.
- Recent candidates are CISA KEV additions in a rolling window (default 90 days) ending on the day being filled, so a day never features something KEV only added later. Candidates are ranked by an explainable impact score, not by CVSS alone or by age: EPSS percentile (strongest signal), CVSS severity, known ransomware use, unauthenticated or code-execution wording, a widely deployed vendor/product, NVD reference count as a proxy for how widely a flaw was discussed, and a freshness bonus for entries added to KEV within the previous 14 days (new CVEs have few references yet). The reasons behind each score are stored as `impact_reasons` and shown in the UI.
- Keep at least one recent CVE in every non-empty calendar. If no eligible recent candidate is available to satisfy this, fail the build rather than publishing an all-historical calendar. After that minimum is met, if additional recent candidates are unavailable, use the next vetted historical candidate. Never fabricate a CVE, score, or exploitation claim.
- CVEs already published for a day are never replaced; later runs only top days up to the target count. Display order within a day (recent by impact score, then historical) is presentation only.
- For 2026, backfill dates already elapsed using only information available as of the relevant date where possible. If exact historical snapshots are unavailable, label entries as retrospectively curated, not as contemporaneous discoveries.
- For future years, schedule publication daily; entries should never be exposed early in the deployed JSON if the surprise matters.

## Entry schema (`data/calendar/2026.json`)
```json
{
  "year": 2026,
  "generated_at": "ISO-8601 UTC timestamp",
  "days": [
    {
      "day": 1,
      "cves": [
        {
          "cve_id": "CVE-2014-0160",
          "category": "historical",
          "title": "Heartbleed",
          "summary": "Reviewed plain-language explanation",
          "lesson": "One practical defensive takeaway",
          "affected_product": "OpenSSL",
          "published_date": "2014-04-07",
          "cvss_score": null,
          "cvss_version": null,
          "epss_score": null,
          "epss_percentile": null,
          "references_count": null,
          "ransomware_use": null,
          "impact_score": 8.0,
          "impact_reasons": ["Landmark vulnerability from the archives"],
          "in_cisa_kev": false,
          "sources": ["https://nvd.nist.gov/vuln/detail/CVE-2014-0160"],
          "editorial_reviewed": true,
          "retrospectively_curated": true
        }
      ]
    }
  ]
}
```
The example is illustrative, not a complete or verified 2026 calendar. Missing scores remain `null`. Display source dates and retrieval dates clearly. The previous one-CVE-per-day `entries` layout is migrated automatically on load.

## UI / visual design
- Warm, restrained Advent-calendar look: deep navy background, evergreen, cranberry and muted gold accents, high contrast, no gimmicky animation.
- Header: "24 days. 72 vulnerabilities. 24 lessons." plus a one-sentence explanation of recent vs historical entries.
- Responsive 6 x 4 door grid on desktop, 4 x 6 on tablet, 2 x 12 on mobile.
- Doors numbered 1–24; closed future doors are disabled and cannot be opened through keyboard or direct URL.
- Opening a door shows that day's CVEs as selectable tiles (three across on desktop, stacked on small screens). The headline CVE is selected by default; choosing another updates the detail panel without leaving the page.
- The detail panel shows CVE ID, title, "Recent" or "From the archives" badge, short explanation, affected product, "Why it made the calendar" chips, exploitation context, one defensive lesson, and direct source links.
- Do not imply all recent CVEs were disclosed that day; label selection as "featured on" rather than "published on".
- Optional filters: Recent / Historical / All. Include accessible focus styles, semantic buttons, keyboard navigation, reduced-motion support, and screen-reader status text.
- Countdown and unlocking use `Europe/London` calendar dates. Server-side publishing is authoritative; browser date is only a UI hint.
- Footer: source attribution, last updated time, and disclaimer that the site is educational, not a vulnerability management feed.

## Suggested repository layout
```text
cve-advent/
  DESIGN.md
  README.md
  requirements.txt
  data/
    historical.json
    calendar/
      2026.json
  scripts/
    fetch_sources.py
    select_entries.py
    publish_day.py
    validate_data.py
  site/
    index.html
    styles.css
    app.js
    data/calendar.json
  tests/
    test_selection.py
    test_schema.py
    test_release_dates.py
  .github/workflows/
    publish.yml
```

## Daily pipeline
1. Run at 08:00 UTC daily from 1 to 24 December, with `workflow_dispatch` for manual retries. GitHub scheduled jobs may be delayed; never rely on exact-minute execution.
2. Fetch CISA KEV JSON with retries, timeout, and a clear User-Agent. Validate schema and retain last known good copy if unavailable.
3. Select one unused eligible recent or historical candidate, using deterministic selection and documented tie-breakers.
4. Enrich the selected CVE from NVD and optionally EPSS. Cache responses; on API failure preserve a valid entry with unknown fields rather than inventing values.
5. Validate CVE format, unique day and ID, category, required text, HTTPS source links, dates, and no future publication.
6. Write immutable daily entry and rebuild only the public subset of `site/data/calendar.json` for days already unlocked.
7. Commit generated data with `GITHUB_TOKEN` repository write permission, or publish directly as a Pages artifact. Configure minimal permissions and prevent overlapping runs.
8. Deploy GitHub Pages. Log failures in Actions and allow a manual rerun.

## Key security / reliability constraints
- No API keys required. NVD API key is an optional future optimization for higher request volume, not an MVP dependency.
- `GITHUB_TOKEN` is provided by GitHub Actions for repository operations; it is not a third-party API key. Use least privilege.
- Do not embed secrets, arbitrary upstream HTML, or untrusted Markdown in the page. Render descriptions with `textContent`, not `innerHTML`.
- Sanitize and validate external URLs before displaying them.
- Add HTTP timeouts, retry/backoff for 429 and 5xx, response size limits, and caching.
- Avoid implying EPSS is an exploitation certainty, or that CVSS is a measure of exploit likelihood.
- Avoid publishing future entries to the public static assets if they are meant to remain surprises.
- Respect public-source terms, attribution, and rate limits.

## Acceptance criteria
- Site renders 24 numbered doors at 320px width and larger without horizontal scrolling.
- Each released door has a valid unique CVE ID, at least one direct authoritative source, and a human-readable defensive lesson.
- No future door's content is present in deployed JSON or HTML.
- Runs successfully without any user-supplied API key.
- Source failure does not erase or alter previously published days.
- Backfilled entries are visibly identified as retrospective where appropriate.
- Automated tests cover duplicate IDs, invalid dates, no candidates, upstream failures, missing CVSS/EPSS, and release gating.

## Copilot implementation instruction
Implement this design in small, testable steps: scaffold repository and data models; implement ingestion and caching; add deterministic selection and tests; create responsive accessible site; then GitHub Actions and Pages deployment. Use public endpoints only. Do not invent CVE metadata or pre-populate unverified claims. Keep historical editorial entries reviewed and sourced. Provide setup and deployment commands in README.md.
