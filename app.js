"use strict";

const demoCsv = `timestamp,user,source_ip,result
2026-06-18T09:01:22Z,alex.morgan,198.51.100.24,success
2026-06-18T09:08:07Z,jordan.lee,192.0.2.44,success
2026-06-18T09:17:11Z,alex.morgan,203.0.113.67,failure
2026-06-18T09:19:48Z,alex.morgan,203.0.113.67,failure
2026-06-18T09:22:36Z,alex.morgan,203.0.113.67,failure
2026-06-18T09:24:03Z,alex.morgan,203.0.113.67,success
2026-06-18T09:25:12Z,jordan.lee,192.0.2.44,success
2026-06-18T09:30:09Z,riley.chen,198.51.100.82,failure
2026-06-18T09:31:47Z,riley.chen,198.51.100.82,failure
2026-06-18T09:35:50Z,riley.chen,198.51.100.82,failure
2026-06-18T09:41:33Z,alex.morgan,198.51.100.24,success`;

const byId = id => document.getElementById(id);
const userFilter = byId("user");
const ipFilter = byId("ip");
const queue = byId("queue");
const evidence = byId("evidence");
const nextSteps = byId("next-steps");
const disposition = byId("disposition");
const previewButton = byId("preview");
const preview = byId("handoff-preview");
const fileInput = byId("file");
const pageSize = 25;
let events = [];
let alerts = [];
let selected = null;
let page = 0;

function element(tag, content, classes) {
  const node = document.createElement(tag);
  if (content !== undefined) node.textContent = content;
  if (classes) node.className = classes;
  return node;
}

function badge(label) {
  return element("span", label.toUpperCase(), "badge " + label);
}

function status(message, error = false) {
  byId("status").textContent = message;
  byId("status").classList.toggle("error", error);
}

function populateFilter(select, values, label) {
  select.replaceChildren(new Option(label, ""));
  const options = document.createDocumentFragment();
  for (const value of [...new Set(values)].sort()) options.append(new Option(value, value));
  select.append(options);
}

function renderTimeline() {
  const filtered = events.filter(event =>
    (!userFilter.value || event.user === userFilter.value) &&
    (!ipFilter.value || event.ip === ipFilter.value));
  const offset = page * pageSize;
  const visible = filtered.slice(offset, offset + pageSize);
  const rows = visible.map(event => {
    const row = element("tr");
    const timestamp = new Date(event.time).toISOString();
    const time = element("td", undefined, "time");
    const timeLabel = element("time", timestamp.slice(11, -1));
    timeLabel.dateTime = timestamp;
    timeLabel.append(element("span", timestamp.slice(0, 10)));
    time.append(timeLabel);
    const account = element("td", event.user);
    account.append(element("span", event.ip, "ip"));
    const result = element("td");
    result.append(badge(event.result));
    row.append(time, account, result);
    return row;
  });
  if (!rows.length) {
    const row = element("tr");
    const cell = element("td", "No events match these filters.", "empty");
    cell.colSpan = 3;
    row.append(cell);
    rows.push(row);
  }
  byId("events").replaceChildren(...rows);
  byId("event-summary").textContent = visible.length
    ? (offset + 1) + "–" + (offset + visible.length) + " of " + filtered.length + " events"
    : "0 events";
  byId("previous").disabled = page === 0;
  byId("next").disabled = offset + pageSize >= filtered.length;
  byId("clear").disabled = !userFilter.value && !ipFilter.value;
}

function renderCase() {
  byId("no-case").hidden = Boolean(selected);
  byId("case-content").hidden = !selected;
  byId("case-id").textContent = selected?.id ?? "";
  if (!selected) return;
  byId("case-severity").replaceChildren(badge(selected.severity));
  byId("case-name").textContent = selected.title;
  byId("case-summary").textContent = selected.summary + " " + selected.user + " · " + selected.ip;
  disposition.value = selected.disposition;
  evidence.value = selected.notes;
  nextSteps.value = selected.nextSteps;
  renderHandoffPreview();
}

function selectedHandoff() {
  return Triage.buildHandoff(selected, events.slice().reverse());
}

function renderHandoffPreview() {
  if (preview.hidden) return;
  const report = selectedHandoff();
  byId("handoff-title").textContent = report.title;
  byId("handoff-sections").replaceChildren(...report.sections.map(({ heading, content }) => {
    const section = element("section");
    section.append(element("h4", heading), element("pre", content));
    return section;
  }));
}

function setPreviewOpen(open) {
  preview.hidden = !open;
  previewButton.setAttribute("aria-expanded", String(open));
}

function selectAlert(alert) {
  selected = alert;
  for (const button of queue.querySelectorAll("button")) {
    button.setAttribute("aria-pressed", String(button.dataset.alertId === alert.id));
  }
  userFilter.value = alert.user;
  ipFilter.value = alert.ip;
  page = 0;
  renderTimeline();
  renderCase();
}

function renderQueue() {
  const items = alerts.map(alert => {
    const item = element("li");
    const button = element("button", undefined, "alert");
    button.type = "button";
    button.dataset.alertId = alert.id;
    button.setAttribute("aria-pressed", "false");
    button.append(badge(alert.severity), element("strong", alert.title),
      element("small", alert.user), element("small", alert.id + " · " + alert.ip, "mono"));
    button.addEventListener("click", () => selectAlert(alert));
    item.append(button);
    return item;
  });
  if (!items.length) items.push(element("li", "No alerts matched the triage rules.", "empty"));
  queue.replaceChildren();
  const fragment = document.createDocumentFragment();
  for (const item of items) fragment.append(item);
  queue.append(fragment);
}

function loadDataset(csv, source) {
  const parsed = Triage.parseCsv(csv);
  setPreviewOpen(false);
  alerts = Triage.buildAlerts(parsed);
  events = parsed.reverse();
  const users = events.map(event => event.user);
  byId("source").textContent = source;
  byId("alert-count").textContent = alerts.length;
  byId("event-count").textContent = events.length;
  byId("user-count").textContent = new Set(users).size;
  populateFilter(userFilter, users, "All users");
  populateFilter(ipFilter, events.map(event => event.ip), "All source IPs");
  renderQueue();
  if (alerts.length) {
    selectAlert(alerts[0]);
  } else {
    selected = null;
    page = 0;
    renderTimeline();
    renderCase();
  }
}

function canReplaceDataset() {
  return !alerts.some(alert => alert.notes || alert.nextSteps || alert.disposition !== "Under review") ||
    window.confirm("Replace this dataset and discard its case notes and dispositions? Export any handoffs you want to keep first.");
}

byId("demo").addEventListener("click", () => {
  if (!canReplaceDataset()) return;
  loadDataset(demoCsv, "Fictional demo · June 18, 2026");
  status("Demo loaded.");
});
byId("import").addEventListener("click", () => fileInput.click());
fileInput.addEventListener("change", async () => {
  const file = fileInput.files[0];
  fileInput.value = "";
  if (!file) return;
  byId("import").disabled = true;
  byId("demo").disabled = true;
  try {
    if (file.size > 5 * 1024 * 1024) throw new Error("Choose a CSV file no larger than 5 MiB.");
    const csv = await file.text();
    if (!canReplaceDataset()) return;
    loadDataset(csv, "Imported file · " + file.name);
    status("Imported " + events.length + " events from " + file.name + ".");
  } catch (error) {
    status(error.message, true);
  } finally {
    byId("import").disabled = false;
    byId("demo").disabled = false;
  }
});
for (const filter of [userFilter, ipFilter]) {
  filter.addEventListener("change", () => { page = 0; renderTimeline(); });
}
byId("clear").addEventListener("click", () => {
  userFilter.value = "";
  ipFilter.value = "";
  page = 0;
  renderTimeline();
});
byId("previous").addEventListener("click", () => { page--; renderTimeline(); });
byId("next").addEventListener("click", () => { page++; renderTimeline(); });
evidence.addEventListener("input", () => {
  selected.notes = evidence.value;
  renderHandoffPreview();
});
nextSteps.addEventListener("input", () => {
  selected.nextSteps = nextSteps.value;
  renderHandoffPreview();
});
disposition.addEventListener("change", () => {
  selected.disposition = disposition.value;
  renderHandoffPreview();
});
previewButton.addEventListener("click", () => {
  setPreviewOpen(preview.hidden);
  if (!preview.hidden) {
    renderHandoffPreview();
    byId("handoff-title").focus();
  }
});
byId("export").addEventListener("click", () => {
  const blob = new Blob([Triage.handoffMarkdown(selectedHandoff())], { type: "text/markdown;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = element("a");
  link.href = url;
  link.download = selected.id + "-handoff.md";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  status("Downloaded " + link.download + ".");
});

loadDataset(demoCsv, "Fictional demo · June 18, 2026");
