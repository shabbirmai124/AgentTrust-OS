"use strict";
const $ = (id) => document.getElementById(id);
const value = (id) => $(id).value;
const dialog = $("dialog");
let key = "", demo = false, s, page = "Overview", filter = "all", query = "", limit = 30, notice = 0;
const icons = {
    Overview: "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
    Agents: "M4 7h16v13H4z M12 3v4 M9 12v2 M15 12v2 M1 12v4 M23 12v4 M10 17h4",
    Policies: "M12 2l9 4v6q0 6-9 10-9-4-9-10V6z M8 12l3 3 5-6",
    Approvals: "M8 5H5v16h14V5h-3 M8 3h8v5H8z M8 14l3 3 5-6",
    "Audit trail": "M5 2h10l4 4v16H5z M14 2v6h5 M9 12h6 M9 16h6",
    Simulator: "M9 3h6 M10 3v7L4 20q0 1 2 1h12q2 0 2-1l-6-10V3 M8 15h8",
    refresh: "M21 4v6h-6 M3 20v-6h6 M4 9a8.5 8.5 0 0 1 16-2l1 3 M3 14l1 3a8.5 8.5 0 0 0 16-2",
    pulse: "M2 12h5l3-9 4 18 3-9h5", deny: "M5 5a10 10 0 1 0 14 14A10 10 0 1 0 5 5L19 19",
    arrow: "M4 12h16 M14 6l6 6-6 6", plus: "M12 5v14 M5 12h14", close: "M6 6l12 12M18 6L6 18",
    clock: "M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20 M12 6v6l4 2",
    box: "M3 7l9-5 9 5v10l-9 5-9-5z M3 7l9 5 9-5 M12 12v10", logout: "M10 4H4v16h6 M10 12h12l-5-5 M22 12l-5 5"
};
const icon = (name) => `<svg aria-hidden="true" class="icon" viewBox="0 0 24 24"><path d="${icons[name]}"/></svg>`;
const brand = `<div class="brand"><svg viewBox="0 0 36 40" aria-hidden="true"><path fill="#9281ff" d="M18 1L34 7v12q0 12-16 20Q2 31 2 19V7Z"/><path fill="#5845ce" d="M18 7L29 11v8q0 9-11 14Q7 28 7 19v-8Z"/><path fill="none" stroke="white" stroke-width="3" d="M11 19l5 5 9-11"/></svg><b>AgentTrust<span> OS</span></b></div>`;
const esc = (v) => String(v ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const btn = (id, text, cls = "") => `<button type="button" data-do="${esc(id)}" class="${cls}">${text}</button>`;
const labels = { allow: "Allowed", deny: "Blocked", review: "Review" };
const reasons = { human_required: "Human approval required", missing_scope: "Missing tool scope", policy_block: "Blocked by policy", in_scope: "Within scope", revoked: "Agent revoked", expired: "Agent expired", approved: "Approved by operator", rejected: "Rejected by operator", review_expired: "Review expired", policy_changed: "Policy changed", unknown_target: "Unknown tool or resource" };
const reason = (r) => r ? esc(reasons[r] || r) : "—";
const tag = (d, text) => `<span class="tag ${d}">${esc(text || labels[d])}</span>`;
const opts = (items, v) => items.map(i => `<option ${i === v ? "selected" : ""} value="${esc(i)}">${esc(i)}</option>`).join("");
const findAgent = (id) => s.agents.find(a => a.id === id);
const nameOf = (id) => findAgent(id)?.name || "Operator";
const avatar = (id) => `<span class="avatar ${["", "allow", "neutral", "review"][s.agents.findIndex(a => a.id === id) % 4] || ""}">${esc(nameOf(id).split(" ").map(x => x[0]).join("").slice(0, 2).toUpperCase())}</span>`;
const person = (id, sub = "") => `<div class="person">${avatar(id)}<div><b>${esc(nameOf(id))}</b>${sub ? "<small>" + esc(sub) + "</small>" : ""}</div></div>`;
const when = (t) => new Date(t * 1000).toLocaleString("en-GB", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" });
const shortTime = (t) => new Date(t * 1000).toTimeString().slice(0, 8);
const active = (a) => a.active && a.expires > s.now;
const due = (e) => e.deadline > s.now ? Math.ceil((e.deadline - s.now) / 60) + " min left" : "Expired";
const dl = (data) => "<dl>" + Object.entries(data).map(([k, v]) => `<dt>${k}</dt><dd>${esc(v)}</dd>`).join("") + "</dl>";
const empty = (t) => `<div class="empty">${t}</div>`;
async function api(path, data = {}) {
    const r = await fetch("/api/" + path, { method: "POST", headers: { "Content-Type": "application/json", Authorization: "Bearer " + key }, body: JSON.stringify(data) });
    const body = await r.json();
    if (!r.ok)
        throw Error(body.error);
    return body;
}
function message(text) {
    if (dialog.open) {
        $("feedback").textContent = text;
        return;
    }
    $("notice").textContent = text;
    window.clearTimeout(notice);
    notice = window.setTimeout(() => $("notice").textContent = "", 4200);
}
function modal(title, body) {
    dialog.innerHTML = `<div class="row"><h2 id="dialogtitle">${title}</h2>${btn("close", "Close", "link")}</div>${body}<p class="error" role="alert" id="feedback"></p>`;
    if (!dialog.open)
        dialog.showModal();
}
function chart(data) {
    const bins = Array.from({ length: 24 }, () => ({ allow: 0, review: 0, deny: 0 }));
    for (const e of data)
        bins[Math.min(23, Math.max(0, 23 - Math.floor((s.now - e.at) / 3600)))][e.decision]++;
    const max = Math.max(4, Math.ceil(Math.max(...bins.map(b => b.allow + b.review + b.deny)) / 4) * 4);
    let svg = "";
    for (let j = 0; j <= 4; j++) {
        const y = 14 + j * 43;
        svg += `<path stroke="#e4e8f2" stroke-dasharray="3 3" d="M32 ${y}H628"/><text x="22" y="${y + 4}" text-anchor="end">${max - j * max / 4}</text>`;
    }
    bins.forEach((b, i) => {
        let y = 186, x = 36 + 24.6 * i;
        svg += `<g><title>${shortTime(s.now - (24 - i) * 3600)} · ${b.allow} allowed, ${b.review} reviews, ${b.deny} blocked</title>`;
        for (const d of ["allow", "review", "deny"]) {
            const h = (b[d] / max) * 172;
            y -= h;
            svg += `<rect x="${x}" y="${y}" width="15.5" height="${h}" rx="2" fill="${{ allow: "#7563dc", review: "#efb34d", deny: "#e46c7a" }[d]}"/>`;
        }
        svg += "</g>";
        if (i % 4 === 0 || i === 23)
            svg += `<text x="${x + 7}" y="209" text-anchor="middle">${i === 23 ? "Now" : shortTime(s.now - (24 - i) * 3600).slice(0, 5)}</text>`;
    });
    return `<div class="plot"><svg viewBox="0 0 640 220" role="img" aria-label="Hourly requests by decision, last 24 hours" preserveAspectRatio="none">${svg}</svg></div>`;
}
function table(headers, rows) {
    return rows.length ? `<div class="scroller"><table><thead><tr>${headers.map(x => "<th>" + x + "</th>").join("")}</tr></thead><tbody>${rows.map(row => "<tr>" + row.map(cell => "<td>" + cell + "</td>").join("") + "</tr>").join("")}</tbody></table></div>` : empty("No matching records.");
}
function calls(events, audit = false) {
    return table(audit ? ["Time", "Event", "Agent", "Tool", "Decision", "Evidence"] : ["Time", "Agent", "Tool", "Resource", "Decision", "Reason", ""], events.map(e => {
        const inspect = btn("inspect:" + e.seq, audit ? "#" + e.seq + "  ↗" : "Details", "link");
        return audit ? [when(e.at), esc(e.kind), person(e.agent), esc(e.tool || "—"), e.decision ? tag(e.decision) : "—", inspect] :
            [shortTime(e.at), person(e.agent), `<code>${esc(e.tool)}</code>`, esc(e.resource), tag(e.decision), reason(e.reason), inspect];
    }));
}
const metric = (title, n, sub, ic, c = "") => `<div class="card"><div class="metric">${title}<span class="badge ${c}">${icon(ic)}</span></div><div class="big">${n.toLocaleString()}</div><small>${sub}</small></div>`;
function overview() {
    const data = s.events.filter(e => e.kind === "call" && e.at > s.now - 86400);
    const risks = s.agents.map(a => ({ agent: a, blocked: data.filter(e => e.agent === a.id && e.decision === "deny").length, review: data.filter(e => e.agent === a.id && e.decision === "review").length })).filter(r => r.blocked + r.review > 0).sort((a, b) => b.blocked - a.blocked);
    const amount = (v) => data.filter(e => e.decision === v).length;
    const pct = (v) => data.length ? (amount(v) * 100 / data.length).toFixed(1) + "% of requests" : "No requests";
    return `<div class="cards">${metric("Tool requests", data.length, s.agents.filter(active).length + " active agents", "pulse")}${metric("Allowed", amount("allow"), pct("allow"), "Policies", "allow")}${metric("Blocked", amount("deny"), pct("deny"), "deny", "deny")}${metric("Sent to review", amount("review"), pct("review"), "Approvals", "review")}</div>
 <div class="split"><article><div class="row"><h2>Decision activity</h2><div class="legend"><span><i class="violet"></i>Allowed</span><span><i class="gold"></i>Review</span><span><i class="rose"></i>Blocked</span></div></div>${chart(data)}</article>
 <article><div class="row"><h2>Approval queue</h2>${tag("review", s.pending.length + " open")}</div>${s.pending.slice(0, 3).map(e => `<div class="reviewline">${person(e.agent, e.tool + " · " + due(e))}${btn("review:" + e.seq, "Review")}</div>`).join("") || empty("Queue is clear.")}<div class="queuefoot">${btn("go:Approvals", "All approvals " + icon("arrow"), "link")}</div></article></div>
 <article><div class="row"><h2>Recent tool requests</h2>${btn("go:Audit trail", "View audit trail " + icon("arrow"), "link")}</div>${calls(data.slice(0, 7))}</article>
 <article class="space"><div class="row"><h2>Risk by agent</h2><small>Ordered by blocked requests in this snapshot</small></div>${table(["Agent", "Blocked", "Sent to review", "Evidence"], risks.map(r => [person(r.agent.id), String(r.blocked), String(r.review), btn("trace:" + r.agent.id, "Investigate", "link")]))}</article>`;
}
function auditRows() {
    const rows = s.events.filter(e => (filter === "all" || filter === e.decision || filter === e.kind) &&
        [e.seq, e.tool, e.resource, nameOf(e.agent), e.reason, e.kind].join(" ").toLowerCase().includes(query.toLowerCase()));
    $("rows").innerHTML = calls(rows.slice(0, limit), true) + (rows.length > limit ? btn("more", "Show more", "link") : "");
}
const tools = () => Object.keys(s.rules);
function content() {
    switch (page) {
        case "Agents": return `<div class="grid">${s.agents.map(a => `<div class="card">${person(a.id, a.id)}${tag(active(a) ? "allow" : "neutral", active(a) ? "Active" : a.active ? "Expired" : "Revoked")}<p class="sub">Tool scopes</p>${a.scopes.map(i => "<code>" + esc(i) + "</code>").join("")}<hr><small>Expires ${when(a.expires)}</small>${active(a) ? `<div class="space">${btn("revoke:" + a.id, "Revoke access", "danger")}</div>` : ""}</div>`).join("") || empty("Register your first agent.")}</div>`;
        case "Policies": return `<article><div class="row"><h2>Tool access</h2>${tag("neutral", "Revision " + s.revision)}</div>${table(["Tool", "Resources", "Minimum control", "Current rule", ""], tools().map((t, i) => [`<code>${t}</code>`, ["Runbook, handbook", "Billing, incident", "Daily, weekly"][i], i ? "Human approval" : "Scope check", tag(s.rules[t]), btn("policy:" + t, "Edit rule")]))}</article><article class="panel space"><h2>Enforcement order</h2><p>1. Check the agent’s status, expiry, resource and tool scope.</p><p>2. Block unknown targets and denied tools. A rule cannot add a missing scope.</p><p>3. Require a single-use human approval for tickets and exports. A policy update invalidates outstanding approvals.</p></article>`;
        case "Approvals": return `<article><div class="row"><h2>Open requests</h2>${tag("review", s.pending.length + " open")}</div>${table(["Request", "Agent", "Tool", "Resource", "Window", ""], s.pending.map(e => ["#" + e.seq, person(e.agent), `<code>${e.tool}</code>`, esc(e.resource), tag(e.deadline <= s.now ? "deny" : "review", due(e)), btn("review:" + e.seq, "Review")]))}</article>`;
        case "Audit trail": return `<article><div class="row"><h2>Evidence ledger</h2><div class="actions">${btn("verify", icon("Policies") + "Verify ledger")}<input id="query" type="search" aria-label="Search evidence" placeholder="Search agent, tool or ID" value="${esc(query)}"><select id="filter" aria-label="Event filter">${opts(["all", "allow", "review", "deny", "call", "resolution", "register", "revoke", "policy"], filter)}</select></div></div><div id="rows"></div></article>`;
        case "Simulator": return `<div class="split"><article class="panel"><h2>Simulate a tool request</h2><p>Evaluate current scopes and rules. No tool runs and no approval is created.</p><label for="subject">Agent</label><select id="subject">${s.agents.map(a => `<option value="${a.id}">${esc(a.name)}</option>`).join("")}</select><label for="tool">Tool</label><select id="tool">${opts(tools())}</select><label for="resource">Resource</label><select id="resource"></select><div class="space">${btn("simulate", "Evaluate request", "primary")}</div></article><article class="panel"><h2>Policy decision</h2><div id="result" aria-live="polite">${empty("Run a simulation to see the decision.")}</div></article></div>`;
        default: return overview();
    }
}
const pages = ["Overview", "Agents", "Policies", "Approvals", "Audit trail", "Simulator"];
function resources() {
    $("resource").innerHTML = opts([...([["runbook", "handbook"], ["billing", "incident"], ["daily", "weekly"]][tools().indexOf(value("tool"))]), "unknown"]);
}
function render() {
    const desc = ["Initial decisions over the last 24 hours · Latest 1,000 events", "Manage scoped credentials and agent access.", "Set the strictest rule needed for each tool.", "Inspect the exact target before granting one-time access.", "Inspect the latest 1,000 events and replay past requests.", "Test changes against the active policy without side effects."][pages.indexOf(page)];
    $("root").innerHTML = `<aside>${brand}${pages.map((p, i) => (i === 0 ? '<div class="caption">Workspace</div>' : i === 4 ? '<div class="caption">Investigate</div>' : "") + btn("go:" + p, icon(p) + p + (p === "Approvals" && s.pending.length ? `<span class="count">${s.pending.length}</span>` : ""), p === page ? "active" : "")).join("")}<div class="tail"><div><i class="dot"></i>Gateway connected</div>${btn("logout", icon("logout") + "Lock console")}</div></aside>
 <main><header><div class="inline">${icon("box")}<strong>${esc(s.tenant)}</strong><span class="muted"> / &nbsp; Runtime security</span></div><div class="inline">${tag(demo ? "review" : "neutral", demo ? "Synthetic demo" : "Local workspace")}<span class="muted">Operator</span><span class="avatar">OP</span></div></header>
 <div class="wrap"><div class="heading"><div><h1>${page === "Overview" ? "Security overview" : page}</h1><p>${desc}</p></div><div class="actions">${btn("refresh", icon("refresh") + "Refresh")}${page === "Agents" ? btn("register", icon("plus") + "Register agent", "primary") : page === "Overview" ? btn("go:Simulator", icon("Simulator") + "Simulate call", "primary") : ""}</div></div>
 ${content()}<p class="space">Snapshot at ${when(s.now)} · Local time · Policy revision ${s.revision}</p></div></main>`;
    if (page === "Audit trail") {
        auditRows();
        $("query").oninput = () => { query = value("query"); limit = 30; auditRows(); };
        $("filter").onchange = () => { filter = value("filter"); limit = 30; auditRows(); };
    }
    if (page === "Simulator") {
        resources();
        $("tool").onchange = resources;
    }
}
async function sync() { const credential = key; const next = await api("snapshot"); if (credential !== key)
    return; s = next; render(); }
function login() {
    key = "";
    query = "";
    filter = "all";
    page = "Overview";
    $("root").innerHTML = `<article class="login panel">${brand}<h2>Operator sign-in</h2><p>Enter your workspace key. It stays in memory until you lock or reload the console.</p><label for="key">Operator key</label><input id="key" type="password" autocomplete="off"><div class="space">${btn("login", demo ? "Reopen synthetic demo" : "Unlock console", "primary")}</div></article>`;
}
function describe(e) {
    return dl({ "Event": "#" + e.seq, "Time": when(e.at), "Agent": nameOf(e.agent), ...(e.tool ? { "Tool": e.tool } : {}), ...(e.resource ? { "Resource": e.resource } : {}), "Policy revision": e.revision, ...(e.parent ? { "Original request": "#" + e.parent } : {}), ...(e.scopes ? { "Scopes": e.scopes.join(", ") } : {}), ...(e.rule ? { "Rule change": e.previous + " → " + e.rule } : {}), ...(e.reason ? { "Reason": reason(e.reason) } : {}), ...(e.output ? { "Fixture result": e.output } : {}) });
}
async function action(id) {
    const [cmd, arg] = id.split(":");
    if (cmd === "close") {
        dialog.close();
        return;
    }
    if (cmd === "logout") {
        dialog.innerHTML = "";
        login();
        return;
    }
    if (cmd === "login") {
        key = demo ? (await api("demo")).key : value("key");
        return sync();
    }
    if (cmd === "go") {
        page = arg;
        query = "";
        filter = "all";
        limit = 30;
        render();
        window.scrollTo(0, 0);
        return;
    }
    if (cmd === "verify") {
        const check = await api("verify");
        modal("Ledger verified", `<p>All ${check.events} records match the stored checksum chain.</p><div class="soft space mono">${esc(check.head)}</div><p>Save the current head independently to compare evidence later. This check trusts the database administrator.</p>`);
        return;
    }
    if (cmd === "refresh") {
        await sync();
        message("Updated " + shortTime(s.now));
        return;
    }
    if (cmd === "trace") {
        page = "Audit trail";
        query = nameOf(arg);
        filter = "all";
        limit = 30;
        render();
        window.scrollTo(0, 0);
        return;
    }
    if (cmd === "more") {
        limit += 30;
        auditRows();
        return;
    }
    if (cmd === "register") {
        modal("Register agent", `<label for="name">Agent name</label><input id="name" maxlength="32" placeholder="Support assistant"><label for="hours">Credential lifetime in hours</label><input id="hours" type="number" min="1" max="720" value="24"><hr><h3>Tool scopes</h3>${tools().map(t => `<label><input type="checkbox" name="scope" value="${t}">${t}</label>`).join("")}<div class="space">${btn("issue", "Issue credential", "primary")}</div>`);
        return;
    }
    if (cmd === "issue") {
        const data = await api("register", { name: value("name"), hours: Number(value("hours")), scopes: Array.from(document.querySelectorAll("[name=scope]:checked")).map(x => x.value) });
        modal("Credential issued", `<p>Copy this key to a secret manager now. It will only appear once.</p><div class="soft mono space">${esc(data.key)}</div><div class="space">${btn("close", "Done", "primary")}</div>`);
        return sync();
    }
    if (cmd === "revoke") {
        modal("Revoke access", `<p>All future actions for ${esc(nameOf(arg))} will be denied. This cannot be undone.</p><div class="space">${btn("confirm:" + arg, "Revoke agent", "danger")}</div>`);
        return;
    }
    if (cmd === "policy") {
        modal("Edit policy", `<p>${esc(arg)} · Revision ${s.revision}</p><label for="rule">Required decision</label><select id="rule">${opts(arg === "catalog.read" ? ["allow", "review", "deny"] : ["review", "deny"], s.rules[arg])}</select><p>Saving a revision invalidates all pending approvals.</p><div class="space">${btn("save:" + arg, "Save revision", "primary")}</div>`);
        return;
    }
    if (cmd === "review") {
        const e = s.pending.find(x => x.seq === Number(arg));
        modal("Review request", `<p>One-time authorization · ${due(e)}</p>${describe(e)}<p>Only the displayed fixture can run. The gateway rechecks access before execution.</p><div class="actions space">${btn("reject:" + arg, "Reject", "danger")}${e.deadline > s.now && e.revision === s.revision && active(findAgent(e.agent)) ? btn("approve:" + arg, "Approve once", "primary") : "<small>Approval unavailable</small>"}</div>`);
        return;
    }
    if (cmd === "inspect") {
        const e = s.events.find(x => x.seq === Number(arg));
        modal("Event evidence", `<p>${esc(e.kind)} · ${e.decision ? tag(e.decision) : "Operator change"}</p>${describe(e)}${e.kind === "call" ? btn("replay:" + arg, "Replay with current policy", "primary") : ""}<div id="comparison"></div>`);
        return;
    }
    if (cmd === "replay" || cmd === "simulate") {
        const r = cmd === "replay" ? await api("replay", { seq: Number(arg) }) : await api("simulate", { agent: value("subject"), tool: value("tool"), resource: value("resource") });
        $(cmd === "replay" ? "comparison" : "result").innerHTML = `<div class="soft space">${tag(r.decision)}<h3 class="space">${reason(r.reason)}</h3><p>Current policy · No execution</p></div>`;
        return;
    }
    let msg = "Saved";
    if (cmd === "save")
        await api("policy", { tool: arg, rule: value("rule"), revision: s.revision });
    else if (cmd === "confirm")
        await api("revoke", { agent: arg });
    else if (cmd === "approve" || cmd === "reject") {
        const result = await api("review", { seq: Number(arg), action: cmd });
        msg = reason(result.reason);
    }
    else
        return;
    dialog.close();
    await sync();
    message(msg);
}
document.addEventListener("click", e => {
    const b = e.target.closest("button[data-do]");
    if (!b)
        return;
    b.disabled = true;
    action(b.dataset.do).catch(e => message(e.message)).finally(() => b.disabled = false);
});
async function init() {
    const r = await api("demo");
    demo = !!r.key;
    if (r.key) {
        key = r.key;
        await sync();
    }
    else
        login();
}
init().catch(e => { login(); message(e.message); });
dialog.addEventListener("close", () => { dialog.innerHTML = ""; });
