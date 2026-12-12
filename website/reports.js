"use strict";

const REPORTS_URL = "data/incident_reports.json";

function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
}

function ist(value, withDate) {
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return "-";
    const options = { timeZone: "Asia/Kolkata", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false };
    if (withDate) Object.assign(options, { day: "2-digit", month: "short", year: "numeric" });
    return date.toLocaleString("en-IN", options) + " IST";
}

function section(title, ...children) {
    const node = el("section", "block");
    node.append(el("h2", null, title), ...children);
    return node;
}

function list(items, className) {
    const ul = el("ul", className || "bullets");
    (items || []).forEach(text => ul.appendChild(el("li", null, text)));
    return ul;
}

function facts(pairs) {
    const dl = el("dl", "facts");
    pairs.filter(([, v]) => v !== null && v !== undefined && v !== "").forEach(([k, v]) => {
        dl.append(el("dt", null, k), el("dd", null, String(v)));
    });
    return dl;
}

function table(headers, rows, className) {
    const wrap = el("div", "table-wrap" + (className ? " " + className : ""));
    const t = el("table");
    const head = el("tr");
    headers.forEach(h => head.appendChild(el("th", null, h)));
    t.appendChild(el("thead")).appendChild(head);
    const body = el("tbody");
    rows.forEach(cells => {
        const tr = el("tr");
        cells.forEach(c => {
            const td = el("td");
            if (c instanceof Node) td.appendChild(c); else td.textContent = c ?? "-";
            tr.appendChild(td);
        });
        body.appendChild(tr);
    });
    t.appendChild(body);
    wrap.appendChild(t);
    return wrap;
}

function chip(text, cls) {
    return el("span", "chip " + (cls || ""), text);
}

// Generic context rules are left off the summary card when a specific rule fired.
function specificRules(rules) {
    const specific = (rules || []).filter(r => r !== "GCP-IAM-001" && r !== "GCP-IAM-004");
    return specific.length ? specific : rules || [];
}

function renderList(data) {
    const target = document.getElementById("reportList");
    data.reports.forEach(r => {
        const card = el("a", "card");
        card.href = "?id=" + encodeURIComponent(r.id);
        const gap = r.detection.outcome !== "Detected";
        card.append(
            el("span", "card-id", r.id),
            el("h3", null, r.title),
            el("p", "muted", `${r.attack} · ${r.tactic}`),
            el("p", "card-result", gap
                ? "Not detectable from audit logs; set-up detected"
                : `Detected by ${specificRules(r.detection.rules).join(", ")} in ${r.detection.time_to_detect_seconds}s`)
        );
        target.appendChild(card);
    });
}

function renderReport(r) {
    const view = document.getElementById("reportView");
    const d = r.detection;
    const gap = d.outcome !== "Detected";

    const head = el("header", "report-head");
    head.append(
        el("p", "eyebrow", `${r.id} · INCIDENT REPORT`),
        el("h1", null, r.title),
        el("div", "chips"),
    );
    head.lastChild.append(
        chip(r.data_label, "emulated"),
        chip(r.severity || "-", gap ? "info" : "critical"),
        chip(gap ? "Not detectable" : `${d.priority || "-"} · detected in ${d.time_to_detect_seconds}s`, gap ? "info" : "ok"),
        chip(r.status.split(":")[0], "closed")
    );

    const overview = facts([
        ["Status", r.status],
        ["Technique", `${r.technique_name} (${r.technique})`],
        ["MITRE ATT&CK", `${r.attack} · ${r.tactic}`],
        ["Date", ist(r.milestones[0].time, true).replace(/,? \d\d:\d\d:\d\d IST$/, "")],
        ["Emulation run", r.run],
    ]);

    const summary = section("1. Summary", el("p", null, r.summary), facts([["Impact if real", r.impact]]));

    const detectionParts = [];
    if (gap) {
        detectionParts.push(el("p", null, d.outcome + "."));
        if (d.set_up_detected_by && d.set_up_detected_by.length) {
            detectionParts.push(el("p", null,
                `The set-up the attacker needed was detected in run ${d.evidence_run}: ${d.set_up_detected_by.join(", ")}.`));
        }
    } else {
        detectionParts.push(facts([
            ["Detected by", d.rules.join(", ")],
            ["What the alert said", r.headline],
            ["Priority", d.priority],
            ["Log delay", d.log_latency_seconds != null ? `${d.log_latency_seconds}s until the event was in Cloud Logging` : null],
            ["Time to detect", d.time_to_detect_seconds != null ? `${d.time_to_detect_seconds}s (log delay + one pipeline run)` : null],
        ]));
        if (d.score_factors && d.score_factors.length) {
            detectionParts.push(el("h3", null, "Why it was prioritised"));
            detectionParts.push(table(["Factor", "Score", "Reason"],
                d.score_factors.map(f => [f.factor, (f.adjustment > 0 ? "+" : "") + f.adjustment, f.reason])));
        }
    }
    const detection = section("2. Detection and analysis", ...detectionParts);

    const timelineRows = [
        ...r.milestones.map(m => ({ time: m.time, phase: "Milestone", rule: "", what: m.event })),
        ...r.timeline.map(t => ({ time: t.time, phase: t.phase, rule: `${t.rule_id} (${t.priority})`, what: t.what })),
    ].sort((a, b) => a.time.localeCompare(b.time));
    const timeline = section("3. Timeline",
        table(["Time", "Phase", "Alert", "What happened"],
            timelineRows.map(x => [ist(x.time), chip(x.phase, "phase-" + x.phase.toLowerCase().replace(/[^a-z]/g, "")), x.rule || "-", x.what]), "times"));
    if (r.linked_alerts.length) {
        timeline.append(el("h3", null, "Linked alerts (correlation and behaviour rules)"),
            table(["First event", "Alert", "What it links"], r.linked_alerts.map(a => [ist(a.time), `${a.rule_id} (${a.priority})`, a.what]), "times"));
    }

    const response = section("4. Containment, eradication and recovery",
        el("h3", null, "What an analyst should do if this were real"), list(r.response.containment, "steps"),
        el("h3", null, "What was done in the lab"), list(r.response.lab_actions));

    const lessons = section("5. Post-incident: lessons learned",
        facts([["Before tuning", r.lessons.before_tuning], ["After tuning", r.lessons.after_tuning]]),
        el("h3", null, "Prevention"), list(r.lessons.prevention));

    const actions = el("p", "actions");
    const back = el("a", "button", "← All reports");
    back.href = "reports.html";
    const print = el("button", "button", "Print / save as PDF");
    print.type = "button";
    print.addEventListener("click", () => window.print());
    actions.append(back, print);

    view.replaceChildren(head, overview, summary, detection, timeline, response, lessons,
        el("p", "muted foot", "EMULATED: an authorised Stratus Red Team test in the lab project. Identities are masked; " +
            "rule outputs come from the published, sanitised SOC data."), actions);
    view.hidden = false;
    document.getElementById("listView").hidden = true;
    document.title = `${r.id} ${r.title} | Cyber SOC`;
}

async function main() {
    const status = document.getElementById("status");
    try {
        const response = await fetch(REPORTS_URL + "?_=" + Date.now(), { cache: "no-store" });
        if (!response.ok) throw new Error("HTTP " + response.status);
        const data = await response.json();
        const id = new URLSearchParams(location.search).get("id");
        const report = id && data.reports.find(r => r.id === id);
        if (report) renderReport(report); else renderList(data);
        if (id && !report) status.textContent = "Report not found; showing all reports.";
    } catch (error) {
        console.error("Incident reports unavailable:", error);
        status.textContent = "The incident reports could not be loaded. Please try again later.";
    }
}

main();
