"use strict";

const find = id => document.getElementById(id);
let offset = 0;
const pageSize = 100;
let generation = 0;
let archive = {rows: [], errors: [], reports: 0};

// Render the filtered event table with text cells for untrusted report values.
function render() {
  const rows = archive.rows;
  const first = rows.length ? offset + 1 : 0;
  find("status").textContent = `${first}–${offset + rows.length} of ${archive.total} events · ${archive.reports} unique reports`;
  find("previous").disabled = !offset;
  find("next").disabled = offset + rows.length >= archive.total;
  find("issues").hidden = archive.errors.length === 0;
  find("issue-count").textContent = `${archive.error_count} unreadable archive files`;
  find("issue-list").replaceChildren(...archive.errors.map(issue => {
    const item = document.createElement("li");
    item.textContent = `${issue.file} — ${issue.message}`;
    return item;
  }));
  const table = find("events");
  table.replaceChildren();
  if (rows.length === 0) {
    const cell = table.insertRow().insertCell();
    cell.colSpan = 7;
    cell.textContent = archive.reports ? "No events match these filters." : "No reports to display.";
    return;
  }
  for (const report of rows) {
    const row = table.insertRow();
    row.title = `${report.file} · archived ${report.archived}`;
    for (const item of [report.event_time || "—", report.event, report.reporter, report.verification, report.subject, report.format, report.detail]) {
      row.insertCell().textContent = item;
    }
  }
}

// Refresh the snapshot without discarding the operator's selected filters.
async function refresh(rescan = true) {
  const current = ++generation;
  find("refresh").disabled = true;
  const params = new URLSearchParams({q: find("search").value.trim(), format: find("format").value,
    event: find("event").value, verification: find("verification").value,
    offset, limit: pageSize, refresh: rescan ? 1 : 0});
  try {
    const response = await fetch("/api/reports?" + params, {cache: "no-store"});
    if (!response.ok) throw new Error("Archive unavailable");
    const result = await response.json();
    if (current === generation) {
      archive = result;
      render();
    }
  } catch (err) {
    if (current === generation) find("status").textContent = err.message;
  } finally {
    if (current === generation) find("refresh").disabled = false;
  }
}

for (const id of ["search", "format", "event", "verification"]) {
  find(id).addEventListener("input", () => { offset = 0; refresh(false); });
}
find("previous").addEventListener("click", () => { offset = Math.max(0, offset - pageSize); refresh(false); });
find("next").addEventListener("click", () => { offset += pageSize; refresh(false); });
find("refresh").addEventListener("click", () => { offset = 0; refresh(); });
refresh();
