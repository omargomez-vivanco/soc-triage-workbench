"use strict";

const Triage = (() => {
  const columns = ["timestamp", "user", "source_ip", "result"];
  const windowMs = 15 * 60 * 1000;

  function readRows(csv) {
    const rows = [];
    let row = [], field = "", state = "start", line = 1, rowLine = 1;
    function endField() {
      row.push(field);
      field = "";
      state = "start";
    }
    function endRow() {
      endField();
      if (row.length > 1 || row[0].trim()) rows.push({ line: rowLine, values: row });
      row = [];
    }
    for (let i = 0; i < csv.length; i++) {
      let char = csv[i];
      if (char === "\r") {
        if (csv[i + 1] === "\n") i++;
        char = "\n";
      }
      if (state === "quoted") {
        if (char === '"' && csv[i + 1] === '"') {
          field += '"';
          i++;
        } else if (char === '"') {
          state = "closed";
        } else {
          field += char;
        }
      } else if (char === ",") {
        endField();
      } else if (char === "\n") {
        endRow();
        rowLine = line + 1;
      } else if (char === '"' && state === "start") {
        state = "quoted";
      } else {
        if (char === '"' || state === "closed") throw new Error("Invalid CSV quoting on line " + line + ".");
        field += char;
        state = "plain";
      }
      if (char === "\n") line++;
    }
    if (state === "quoted") throw new Error("Unclosed quoted field starting in record on line " + rowLine + ".");
    endRow();
    return rows;
  }

  function parseTime(value) {
    const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):([0-5]\d):([0-5]\d)(?:\.\d{1,3})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/.exec(value);
    if (!match) return NaN;
    const [, year, month, day, hour] = match;
    const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
    const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if (+month < 1 || +month > 12 || +day < 1 || +day > days[month - 1] || +hour > 23) return NaN;
    return Date.parse(value);
  }

  function normalizeIp(value) {
    if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(value)) {
      const parts = value.split(".").map(Number);
      return parts.every(part => part <= 255) ? parts.join(".") : "";
    }
    if (!value.includes(":") || !/^[\da-f:.]+$/i.test(value)) return "";
    try {
      return new URL("http://[" + value + "]").hostname.slice(1, -1);
    } catch {
      return "";
    }
  }

  function parseCsv(csv) {
    const [header, ...rows] = readRows(csv.replace(/^\uFEFF/, ""));
    const names = header?.values.map(value => value.trim()) ?? [];
    if (names.length !== columns.length || !columns.every(column => names.includes(column))) {
      throw new Error("CSV must contain exactly these headers: " + columns.join(", ") + ".");
    }
    if (!rows.length) throw new Error("The CSV contains no authentication events.");
    return rows.map(({ line, values }) => {
      if (values.length !== columns.length) throw new Error("Expected four fields on line " + line + ".");
      const [timestamp, user, sourceIp, rawResult] = columns.map(column => values[names.indexOf(column)].trim());
      const time = parseTime(timestamp);
      const ip = normalizeIp(sourceIp);
      const result = rawResult.toLowerCase();
      if (!Number.isFinite(time)) throw new Error("Invalid timestamp on line " + line + ". Include a timezone.");
      if (!user || /[\x00-\x1f\x7f]/.test(user)) throw new Error("Invalid user on line " + line + ".");
      if (!ip) throw new Error("Invalid source IP on line " + line + ".");
      if (result !== "success" && result !== "failure") throw new Error("Expected success or failure on line " + line + ".");
      return { time, user, ip, result };
    }).sort((a, b) => a.time - b.time);
  }

  function buildAlerts(events) {
    const groups = new Map();
    for (const event of events) {
      const key = JSON.stringify([event.user, event.ip]);
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(event);
    }

    const alerts = [];
    for (const group of groups.values()) {
      const failures = [];
      let start = 0;
      let candidate;
      for (const event of group) {
        while (start < failures.length && event.time - failures[start].time > windowMs) start++;
        if (event.result === "failure") failures.push(event);
        const count = failures.length - start;
        if (count < 3) continue;
        const high = event.result === "success";
        if (candidate?.severity === "high" && !high) continue;
        candidate = {
          severity: high ? "high" : "medium",
          title: high ? "Success after repeated failures" : "Repeated sign-in failures",
          user: event.user,
          ip: event.ip,
          time: event.time,
          summary: high
            ? count + " failed sign-ins preceded a success within 15 minutes for this user and source IP."
            : count + " failed sign-ins occurred within 15 minutes for this user and source IP."
        };
      }
      if (candidate) alerts.push(candidate);
    }
    return alerts.sort((a, b) => Number(b.severity === "high") - Number(a.severity === "high") || b.time - a.time)
      .map((alert, index) => ({
        ...alert,
        id: "AUTH-" + String(index + 1).padStart(3, "0"),
        disposition: "Under review",
        notes: "",
        nextSteps: ""
      }));
  }

  function literalBlock(value) {
    const runs = value.match(/~+/g) ?? [];
    const fence = "~".repeat(runs.reduce((length, run) => Math.max(length, run.length + 1), 3));
    return fence + "\n" + value + "\n" + fence;
  }

  function buildHandoff(alert, events) {
    const context = events.filter(event => event.user === alert.user && event.ip === alert.ip &&
      event.time >= alert.time - windowMs && event.time <= alert.time);
    const sections = [
      { heading: "Alert", content: [
        alert.title,
        "Severity: " + alert.severity.toUpperCase(),
        "User: " + alert.user,
        "Source IP: " + alert.ip,
        "Alert time (UTC): " + new Date(alert.time).toISOString(),
        "Disposition: " + alert.disposition,
        "",
        alert.summary
      ].join("\n") },
      { heading: "Evidence notes", content: alert.notes.trim() ? alert.notes : "No evidence notes recorded." }
    ];
    if (alert.nextSteps?.trim()) {
      sections.push({ heading: "Recommended next steps", content: alert.nextSteps });
    }
    sections.push({
      heading: "Authentication events (UTC)",
      content: context.map(event => new Date(event.time).toISOString() + "  " + event.result.toUpperCase()).join("\n")
    });
    return { title: "SOC handoff — " + alert.id, sections };
  }

  function handoffMarkdown(report) {
    const sections = report.sections.map(({ heading, content }) => "## " + heading + "\n\n" + literalBlock(content));
    return ["# " + report.title, ...sections].join("\n\n") + "\n";
  }

  return { parseCsv, buildAlerts, buildHandoff, handoffMarkdown };
})();
