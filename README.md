# CVE Advent Calendar

A small, static GitHub Pages site featuring up to 24 notable vulnerabilities and practical defensive lessons. It uses CISA KEV, NVD, and FIRST EPSS public data; no API key or site framework is required.

## Local build

Use Python 3.12 or newer:

```sh
python scripts/build_calendar.py
python -m http.server --directory site 8000
```

Open `http://localhost:8000`. The builder updates `data/calendar/<year>.json` and the public subset in `site/data/calendar.json`. Each released day lists three CVEs (two recent, one historical). Recent CVEs are the highest-impact CISA KEV additions known on that day, ranked by EPSS, CVSS, ransomware use, reach and NVD reference count; the reasons are shown on the site. CVEs already assigned to a day are retained; only released doors are copied into the public JSON. A first run over many days queries NVD in batches and takes about a minute because of its unauthenticated rate limit. Historical editorial entries (at least 24 are needed) are maintained in `data/historical.json`.

Run the tests with:

```sh
python -m unittest discover -s tests
```

## GitHub Pages

Set the repository's Pages source to **GitHub Actions** and push to `main`. The workflow in `.github/workflows/publish.yml` runs daily at 09:00 UTC and can also be started manually. It fetches current public data, runs tests, freezes newly released entries in the repository, and deploys the static site. GitHub Actions may start scheduled runs late; the server-generated published JSON remains authoritative.

The site is educational and is not a vulnerability management feed.
