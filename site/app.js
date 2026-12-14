const doorsElement = document.querySelector("#doors");
const dayElement = document.querySelector("#day");
const cveListElement = document.querySelector("#cve-list");
const statusElement = document.querySelector("#status");

function addMetric(container, label, value) {
  if (value === null || value === undefined || value === "") return;
  const item = document.createElement("div");
  const term = document.createElement("dt");
  const description = document.createElement("dd");
  term.textContent = label;
  description.textContent = value;
  item.append(term, description);
  container.append(item);
}

function categoryLabel(entry) {
  return entry.category === "recent" ? "Recent" : "From the archives";
}

function showCve(entry, button) {
  document.querySelector("#entry-title").textContent = entry.title;
  document.querySelector("#entry-category").textContent = categoryLabel(entry);
  document.querySelector("#entry-cve").textContent = entry.cve_id;
  document.querySelector("#entry-product").textContent = `Affected product: ${entry.affected_product}`;
  document.querySelector("#entry-summary").textContent = entry.summary;
  const reasons = document.querySelector("#entry-reasons");
  reasons.replaceChildren();
  for (const reason of entry.impact_reasons ?? []) {
    const item = document.createElement("li");
    item.textContent = reason;
    reasons.append(item);
  }
  reasons.previousElementSibling.hidden = reasons.childElementCount === 0;
  const context = entry.in_cisa_kev
    ? `Listed in CISA KEV${entry.kev_date_added ? ` on ${entry.kev_date_added}` : ""}.`
    : "Not currently listed in CISA KEV.";
  document.querySelector("#entry-context").textContent = entry.retrospectively_curated
    ? `${context} Retrospectively curated for this calendar.`
    : context;
  document.querySelector("#entry-lesson").textContent = `Defensive lesson: ${entry.lesson}`;
  const metrics = document.querySelector("#entry-metrics");
  metrics.replaceChildren();
  addMetric(metrics, "CVE published", entry.published_date);
  addMetric(metrics, "CVSS", entry.cvss_score === null ? null : `${entry.cvss_score} (v${entry.cvss_version ?? "unknown"})`);
  addMetric(metrics, "EPSS", entry.epss_score === null ? null : `${(entry.epss_score * 100).toFixed(2)}%`);

  const sources = document.querySelector("#entry-sources");
  sources.replaceChildren();
  for (const source of entry.sources) {
    let url;
    try {
      url = new URL(source);
    } catch {
      continue;
    }
    if (url.protocol !== "https:") continue;
    const item = document.createElement("li");
    const link = document.createElement("a");
    link.href = url.href;
    link.textContent = url.hostname;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    item.append(link);
    sources.append(item);
  }
  cveListElement.querySelectorAll(".cve-tile").forEach((tile) => tile.setAttribute("aria-pressed", "false"));
  button.setAttribute("aria-pressed", "true");
  statusElement.textContent = `Showing ${entry.cve_id}: ${entry.title}.`;
}

function showDay(day, doorButton, year) {
  dayElement.hidden = false;
  document.querySelector("#day-featured").textContent =
    `Featured on ${new Date(Date.UTC(year, 11, day.day)).toLocaleDateString("en-GB", { day: "numeric", month: "long", timeZone: "UTC" })}`;
  document.querySelector("#day-heading").textContent = `Day ${day.day}: ${day.cves.length} vulnerabilities`;
  document.querySelectorAll(".door").forEach((door) => door.setAttribute("aria-expanded", "false"));
  doorButton.setAttribute("aria-expanded", "true");

  cveListElement.replaceChildren();
  const tiles = day.cves.map((cve) => {
    const item = document.createElement("li");
    const tile = document.createElement("button");
    const title = document.createElement("span");
    const meta = document.createElement("span");
    tile.type = "button";
    tile.className = "cve-tile";
    tile.setAttribute("aria-pressed", "false");
    title.className = "cve-tile-title";
    title.textContent = cve.title;
    meta.className = "cve-tile-meta";
    meta.textContent = `${cve.cve_id} · ${categoryLabel(cve)}`;
    tile.append(title, meta);
    tile.addEventListener("click", () => showCve(cve, tile));
    item.append(tile);
    cveListElement.append(item);
    return tile;
  });
  showCve(day.cves[0], tiles[0]);
  statusElement.textContent = `Opened day ${day.day} with ${day.cves.length} vulnerabilities.`;
  dayElement.scrollIntoView({ block: "nearest" });
}

async function loadCalendar() {
  try {
    const response = await fetch("data/calendar.json", { cache: "no-store" });
    if (!response.ok) throw new Error(`Calendar data returned ${response.status}`);
    const calendar = await response.json();
    const released = new Map(calendar.days.map((day) => [day.day, day]));
    document.querySelector("#calendar-year").textContent = calendar.year;
    for (let dayNumber = 1; dayNumber <= 24; dayNumber += 1) {
      const day = released.get(dayNumber);
      const button = document.createElement("button");
      button.className = "door";
      button.type = "button";
      button.textContent = String(dayNumber);
      button.disabled = !day;
      button.setAttribute("aria-label", day ? `Open day ${dayNumber}, ${day.cves.length} vulnerabilities` : `Day ${dayNumber} is not available yet`);
      button.setAttribute("aria-expanded", "false");
      if (day) button.addEventListener("click", () => showDay(day, button, calendar.year));
      doorsElement.append(button);
    }
    const updated = calendar.generated_at
      ? new Date(calendar.generated_at).toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" }) + " UTC"
      : "not yet updated";
    document.querySelector("#updated").textContent = `Last updated ${updated}.`;
  } catch (error) {
    statusElement.textContent = "Calendar data could not be loaded.";
    console.error("Could not load Advent calendar data:", error);
  }
}

loadCalendar();
