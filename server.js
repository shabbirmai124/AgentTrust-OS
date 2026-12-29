// Node.js runtime port of AgentTrust OS (src/lib.rs, src/gateway.rs, src/demo.rs, src/http.rs)
// Uses an in-memory store matching db/schema.sql with zero external runtime dependencies.
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_DIR = path.join(__dirname, "web");
const MAX_LEDGER_EVENTS = 50000;
const MAX_ADMINS_FILE_BYTES = 32768;
const UTF8_DECODER = new TextDecoder("utf-8", { fatal: true });
const SECURE_HEADERS = {
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Content-Security-Policy":
    "default-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'",
};

const TOOLS = ["catalog.read", "ticket.create", "report.export"];
const FIXTURES = {
  "catalog.read": {
    runbook: "Check service status and page the on-call team",
    handbook: "Escalate billing disputes to the account owner",
  },
  "ticket.create": {
    billing: "Billing ticket recorded",
    incident: "Incident ticket recorded",
  },
  "report.export": {
    daily: "Daily fixture total 12",
    weekly: "Weekly fixture total 84",
  },
};

const TOOL_MASK = {
  "catalog.read": 1,
  "ticket.create": 2,
  "report.export": 4,
};

const BODY_LIMIT = 4096;
const BAD = [400, "invalid request"];
const AUTH = [401, "invalid credential"];
const ROLE = [403, "wrong credential role"];
const MISSING = [404, "unknown record"];
const CONFLICT = [409, "state changed or request conflict"];
const LIMIT = [429, "workspace capacity reached"];
const DB_ERROR = [503, "storage unavailable"];

class HttpError extends Error {
  constructor(pair) {
    super(pair[1]);
    this.status = pair[0];
    this.reason = pair[1];
  }
}

function nowSec() {
  return Math.floor(Date.now() / 1000);
}

function digest(input) {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

function randomHex() {
  return crypto.randomBytes(32).toString("hex");
}

function constantEq(a, b) {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function isTenantName(t) {
  return typeof t === "string" && /^[a-z][a-z0-9-]{0,31}$/.test(t);
}

function isIdentifier(t) {
  return typeof t === "string" && /^[A-Za-z0-9_-]*$/.test(t);
}

function scopesFromMask(mask) {
  return TOOLS.filter((_, i) => (mask & (1 << i)) !== 0);
}

function validTarget(tool, resource) {
  return Boolean(FIXTURES[tool] && Object.hasOwn(FIXTURES[tool], resource));
}

function fixtureOutput(tool, resource) {
  return validTarget(tool, resource) ? FIXTURES[tool][resource] : null;
}

// Mirrors src/lib.rs authorize() + evaluate()
function authorize(i) {
  if (!["call", "preview", "approve", "reject"].includes(i.mode)) {
    return { decision: "deny", reason: "invalid_mode", output: null };
  }
  if (i.mode === "reject") {
    return { decision: "deny", reason: "rejected", output: null };
  }
  if (!i.active) {
    return { decision: "deny", reason: "revoked", output: null };
  }
  if (i.now >= i.expires) {
    return { decision: "deny", reason: "expired", output: null };
  }
  if (!validTarget(i.tool, i.resource)) {
    return { decision: "deny", reason: "unknown_target", output: null };
  }
  const bit = TOOL_MASK[i.tool];
  if (i.scopes > 7 || (i.scopes & bit) === 0) {
    return { decision: "deny", reason: "missing_scope", output: null };
  }
  if (i.rule !== "allow" && i.rule !== "review") {
    return { decision: "deny", reason: "policy_block", output: null };
  }
  const gated = i.rule === "review" || i.tool !== "catalog.read";
  if (i.mode === "approve") {
    if (i.now >= i.deadline) {
      return { decision: "deny", reason: "review_expired", output: null };
    }
    if (i.bound !== i.revision || !gated) {
      return { decision: "deny", reason: "policy_changed", output: null };
    }
    return { decision: "allow", reason: "approved", output: null };
  }
  if (gated) {
    return { decision: "review", reason: "human_required", output: null };
  }
  return { decision: "allow", reason: "in_scope", output: null };
}

function evaluatePolicy(i) {
  const res = authorize(i);
  if (res.decision === "allow" && i.mode !== "preview") {
    res.output = fixtureOutput(i.tool, i.resource);
  }
  return res;
}

// Rejects top-level duplicate keys like src/input.rs Body::parse
function hasDuplicateTopLevelKeys(raw) {
  let i = 0;
  const len = raw.length;
  const skipWs = () => {
    while (i < len && /\s/.test(raw[i])) i++;
  };
  const readString = () => {
    if (raw[i] !== '"') return null;
    i++;
    let out = "";
    while (i < len) {
      const ch = raw[i++];
      if (ch === "\\") {
        if (i >= len) return null;
        const esc = raw[i++];
        if (esc === "u") {
          const hex = raw.slice(i, i + 4);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) return null;
          out += String.fromCharCode(parseInt(hex, 16));
          i += 4;
        } else {
          out += esc;
        }
      } else if (ch === '"') {
        return out;
      } else {
        out += ch;
      }
    }
    return null;
  };
  const skipValue = () => {
    skipWs();
    const ch = raw[i];
    if (ch === '"') {
      return readString() !== null;
    }
    if (ch === "{") {
      i++;
      skipWs();
      if (raw[i] === "}") {
        i++;
        return true;
      }
      while (i < len) {
        skipWs();
        if (readString() === null) return false;
        skipWs();
        if (raw[i++] !== ":") return false;
        if (!skipValue()) return false;
        skipWs();
        if (raw[i] === ",") {
          i++;
          continue;
        }
        if (raw[i] === "}") {
          i++;
          return true;
        }
        return false;
      }
      return false;
    }
    if (ch === "[") {
      i++;
      skipWs();
      if (raw[i] === "]") {
        i++;
        return true;
      }
      while (i < len) {
        if (!skipValue()) return false;
        skipWs();
        if (raw[i] === ",") {
          i++;
          continue;
        }
        if (raw[i] === "]") {
          i++;
          return true;
        }
        return false;
      }
      return false;
    }
    while (i < len && !",}] \t\r\n".includes(raw[i])) i++;
    return true;
  };

  skipWs();
  if (raw[i++] !== "{") return true;
  skipWs();
  if (raw[i] === "}") return false;
  const seen = new Set();
  while (i < len) {
    skipWs();
    const key = readString();
    if (key === null || seen.has(key)) return true;
    seen.add(key);
    skipWs();
    if (raw[i++] !== ":") return true;
    if (!skipValue()) return true;
    skipWs();
    if (raw[i] === ",") {
      i++;
      continue;
    }
    if (raw[i] === "}") return false;
    return true;
  }
  return true;
}

class Body {
  constructor(obj) {
    this.obj = obj;
  }
  static parse(raw) {
    if (
      typeof raw !== "string" ||
      !raw.trim().startsWith("{") ||
      raw.includes("\\u0000") ||
      raw.includes("\0")
    ) {
      throw new HttpError(BAD);
    }
    if (hasDuplicateTopLevelKeys(raw)) {
      throw new HttpError(BAD);
    }
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw new HttpError(BAD);
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new HttpError(BAD);
    }
    return new Body(parsed);
  }
  fields(names) {
    const keys = Object.keys(this.obj);
    if (keys.length !== names.length) throw new HttpError(BAD);
    for (const name of names) {
      if (!Object.hasOwn(this.obj, name)) throw new HttpError(BAD);
    }
  }
  text(k) {
    const v = this.obj[k];
    if (typeof v !== "string") throw new HttpError(BAD);
    return v;
  }
  number(k) {
    const v = this.obj[k];
    if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 0) {
      throw new HttpError(BAD);
    }
    return v;
  }
  mask() {
    const arr = this.obj.scopes;
    if (!Array.isArray(arr)) throw new HttpError(BAD);
    let mask = 0;
    for (const item of arr) {
      if (typeof item !== "string") throw new HttpError(BAD);
      const idx = TOOLS.indexOf(item);
      if (idx === -1) throw new HttpError(BAD);
      const bit = 1 << idx;
      if ((mask & bit) !== 0) throw new HttpError(BAD);
      mask |= bit;
    }
    if (mask === 0) throw new HttpError(BAD);
    return mask;
  }
  target() {
    const tool = this.text("tool");
    const resource = this.text("resource");
    if (!/^[a-z.]{1,32}$/.test(tool) || !/^[a-z-]{1,32}$/.test(resource)) {
      throw new HttpError(BAD);
    }
    return [tool, resource];
  }
}

function checksum(tenant, prev, key, fp, payload) {
  return digest(`${tenant}\n${prev}\n${key}\n${fp}\n${payload}`);
}

// In-memory store mirroring db/schema.sql
class InMemoryStore {
  constructor() {
    this.accounts = new Map();
    this.identities = new Map(); // tenant -> Map(id -> agent)
    this.ledger = new Map(); // tenant -> Array<{seq, request_key, fingerprint, payload, checksum}>
    this.queue = new Map(); // tenant -> Set<number>
  }
  ensureTenant(tenant) {
    if (!this.accounts.has(tenant)) {
      this.accounts.set(tenant, {
        tenant,
        revision: 1,
        read_rule: "allow",
        ticket_rule: "review",
        export_rule: "review",
        seq: 0,
        head: "root",
      });
      this.identities.set(tenant, new Map());
      this.ledger.set(tenant, []);
      this.queue.set(tenant, new Set());
    }
  }
  ready() {
    return true;
  }
}

class Gateway {
  constructor(store, keysCsv) {
    this.db = store;
    this.admins = new Map();
    for (const rawKey of keysCsv.split(",")) {
      const key = rawKey.trim();
      const dot = key.indexOf(".");
      if (dot === -1) throw new HttpError(AUTH);
      const tenant = key.slice(0, dot);
      const secret = key.slice(dot + 1);
      if (
        !isTenantName(tenant) ||
        secret.length < 40 ||
        secret.length > 100 ||
        !isIdentifier(secret) ||
        this.admins.has(tenant)
      ) {
        throw new HttpError(AUTH);
      }
      this.admins.set(tenant, digest(key));
      this.db.ensureTenant(tenant);
    }
  }

  handle(key, route, raw, clock = null) {
    const dot = key.indexOf(".");
    if (dot === -1) throw new HttpError(AUTH);
    const tenant = key.slice(0, dot);
    const secret = key.slice(dot + 1);
    if (
      !isTenantName(tenant) ||
      !isIdentifier(secret) ||
      secret.length < 40 ||
      secret.length > 100
    ) {
      throw new HttpError(AUTH);
    }
    const adminHash = this.admins.get(tenant);
    if (!adminHash) throw new HttpError(AUTH);
    const hash = digest(key);
    const isAdmin = constantEq(adminHash, hash);
    const body = Body.parse(raw);

    const now = clock === null ? nowSec() : clock;
    const account = this.db.accounts.get(tenant);
    if (!account) throw new HttpError(DB_ERROR);

    const session = new Session(this.db, tenant, now, account);
    if (isAdmin) {
      return session.operator(route, body);
    }
    const identities = this.db.identities.get(tenant);
    let agent = null;
    for (const entry of identities.values()) {
      if (constantEq(entry.key_digest, hash)) {
        agent = entry;
        break;
      }
    }
    if (!agent) throw new HttpError(AUTH);
    return session.agentRequest(route, body, agent);
  }
}

class Session {
  constructor(db, tenant, now, account) {
    this.db = db;
    this.tenant = tenant;
    this.now = now;
    this.account = account;
  }

  getAgent(id) {
    const agent = this.db.identities.get(this.tenant).get(id);
    if (!agent) throw new HttpError(MISSING);
    return agent;
  }

  ruleFor(tool) {
    if (tool === "catalog.read") return this.account.read_rule;
    if (tool === "ticket.create") return this.account.ticket_rule;
    if (tool === "report.export") return this.account.export_rule;
    return "deny";
  }

  evaluate(agent, tool, resource, mode, bound, deadline) {
    return evaluatePolicy({
      mode,
      active: agent.active,
      now: this.now,
      expires: agent.expires,
      scopes: agent.mask,
      tool,
      resource,
      rule: this.ruleFor(tool),
      revision: this.account.revision,
      bound,
      deadline,
    });
  }

  append(kind, actor, fields, request = null) {
    const ledger = this.db.ledger.get(this.tenant);
    if (ledger.length >= MAX_LEDGER_EVENTS) {
      throw new HttpError(LIMIT);
    }
    const nextSeq = this.account.seq + 1;
    const reqKey = request ? request[0] : `event-${nextSeq}`;
    const fp = request ? request[1] : "-";
    const entryObj = {
      seq: nextSeq,
      at: this.now,
      revision: this.account.revision,
      kind,
      actor,
      ...fields,
    };
    const payload = JSON.stringify(entryObj);
    const hash = checksum(this.tenant, this.account.head, reqKey, fp, payload);
    ledger.push({
      seq: nextSeq,
      request_key: reqKey,
      fingerprint: fp,
      payload,
      checksum: hash,
    });
    this.account.seq = nextSeq;
    this.account.head = hash;
    return entryObj;
  }

  verify() {
    let head = "root";
    let seq = 0;
    const rows = this.db.ledger.get(this.tenant);
    for (const r of rows) {
      seq += 1;
      head = checksum(this.tenant, head, r.request_key, r.fingerprint, r.payload);
      if (r.seq !== seq || r.checksum !== head) {
        throw new HttpError([409, "ledger mismatch"]);
      }
    }
    if (head !== this.account.head || seq !== this.account.seq) {
      throw new HttpError([409, "ledger head mismatch"]);
    }
    return { verified: true, events: seq, head };
  }

  expirePending() {
    const queue = this.db.queue.get(this.tenant);
    const ledger = this.db.ledger.get(this.tenant);
    const sorted = Array.from(queue).sort((a, b) => a - b);
    for (const seq of sorted) {
      const row = ledger[seq - 1];
      if (!row) continue;
      const ev = JSON.parse(row.payload);
      if (ev.deadline > this.now) continue;
      queue.delete(seq);
      const agent = this.getAgent(ev.agent);
      this.append(
        "resolution",
        "system",
        {
          agent: agent.id,
          parent: seq,
          tool: ev.tool,
          resource: ev.resource,
          decision: "deny",
          reason: "review_expired",
          output: null,
        },
        [`resolved-${seq}`, "-"]
      );
    }
  }

  agentJson(a) {
    return {
      id: a.id,
      name: a.name,
      scopes: scopesFromMask(a.mask),
      active: a.active,
      expires: a.expires,
    };
  }

  snapshot() {
    const agents = Array.from(this.db.identities.get(this.tenant).values())
      .sort((a, b) => a.name.localeCompare(b.name))
      .map((a) => this.agentJson(a));
    const ledger = this.db.ledger.get(this.tenant);
    const events = ledger
      .slice(-1000)
      .reverse()
      .map((r) => JSON.parse(r.payload));
    const pending = Array.from(this.db.queue.get(this.tenant))
      .sort((a, b) => a - b)
      .map((seq) => JSON.parse(ledger[seq - 1].payload));
    return {
      tenant: this.tenant,
      now: this.now,
      revision: this.account.revision,
      rules: {
        "catalog.read": this.account.read_rule,
        "ticket.create": this.account.ticket_rule,
        "report.export": this.account.export_rule,
      },
      agents,
      pending,
      events,
    };
  }

  operator(route, b) {
    switch (route) {
      case "snapshot":
        b.fields([]);
        this.expirePending();
        return this.snapshot();

      case "verify":
        b.fields([]);
        return this.verify();

      case "register": {
        b.fields(["name", "scopes", "hours"]);
        const name = b.text("name");
        const hours = b.number("hours");
        const mask = b.mask();
        if (
          name.length < 2 ||
          name.length > 32 ||
          name.trim() !== name ||
          !/^[A-Za-z][A-Za-z0-9 -]*$/.test(name) ||
          hours < 1 ||
          hours > 720
        ) {
          throw new HttpError(BAD);
        }
        const identities = this.db.identities.get(this.tenant);
        for (const existing of identities.values()) {
          if (existing.name.toLowerCase() === name.toLowerCase()) {
            throw new HttpError(CONFLICT);
          }
        }
        if (identities.size >= 1000) throw new HttpError(LIMIT);
        const key = `${this.tenant}.${randomHex()}`;
        const id = `ag_${randomHex().slice(0, 24)}`;
        const expires = this.now + hours * 3600;
        identities.set(id, {
          id,
          name,
          key_digest: digest(key),
          mask,
          expires,
          active: true,
        });
        this.append("register", "operator", {
          agent: id,
          scopes: scopesFromMask(mask),
          expires,
        });
        return { key, id };
      }

      case "revoke": {
        b.fields(["agent"]);
        const agent = this.getAgent(b.text("agent"));
        if (!agent.active) throw new HttpError(CONFLICT);
        agent.active = false;
        return this.append("revoke", "operator", { agent: agent.id });
      }

      case "policy": {
        b.fields(["revision", "tool", "rule"]);
        if (this.account.revision !== b.number("revision")) {
          throw new HttpError(CONFLICT);
        }
        const tool = b.text("tool");
        const rule = b.text("rule");
        const idx = TOOLS.indexOf(tool);
        if (idx === -1) throw new HttpError(BAD);
        if (!(rule === "review" || rule === "deny" || (idx === 0 && rule === "allow"))) {
          throw new HttpError(BAD);
        }
        const cols = ["read_rule", "ticket_rule", "export_rule"];
        const previous = this.account[cols[idx]];
        this.account[cols[idx]] = rule;
        this.account.revision += 1;
        return this.append("policy", "operator", { tool, rule, previous });
      }

      case "simulate": {
        b.fields(["agent", "tool", "resource"]);
        const [tool, resource] = b.target();
        const agent = this.getAgent(b.text("agent"));
        return this.evaluate(agent, tool, resource, "preview", 0, 0);
      }

      case "review":
      case "replay": {
        const isReview = route === "review";
        let mode = "preview";
        if (isReview) {
          b.fields(["seq", "action"]);
          const act = b.text("action");
          if (act !== "approve" && act !== "reject") throw new HttpError(BAD);
          mode = act;
        } else {
          b.fields(["seq"]);
        }
        const seq = b.number("seq");
        if (seq === 0 || seq > this.account.seq) throw new HttpError(CONFLICT);
        const ledger = this.db.ledger.get(this.tenant);
        const row = ledger[seq - 1];
        if (!row) throw new HttpError(MISSING);
        const prior = JSON.parse(row.payload);
        if (prior.kind !== "call" || (isReview && prior.decision !== "review")) {
          throw new HttpError(BAD);
        }
        const queue = this.db.queue.get(this.tenant);
        if (isReview && !queue.has(seq)) throw new HttpError(CONFLICT);
        const agent = this.getAgent(prior.agent);
        const result = this.evaluate(
          agent,
          prior.tool,
          prior.resource,
          mode,
          prior.revision,
          prior.deadline
        );
        if (!isReview) return result;
        queue.delete(seq);
        return this.append(
          "resolution",
          "operator",
          {
            agent: agent.id,
            parent: seq,
            tool: prior.tool,
            resource: prior.resource,
            ...result,
          },
          [`resolved-${seq}`, "-"]
        );
      }

      case "call":
      case "status":
        throw new HttpError(ROLE);

      default:
        throw new HttpError(MISSING);
    }
  }

  agentRequest(route, b, agent) {
    if (route === "call") b.fields(["request_id", "tool", "resource"]);
    else if (route === "status") b.fields(["request_id"]);
    else throw new HttpError(ROLE);

    const rid = b.text("request_id");
    if (rid.length < 8 || rid.length > 80 || !isIdentifier(rid)) {
      throw new HttpError(BAD);
    }
    const reqKey = digest(`${agent.id}/${rid}`);
    const ledger = this.db.ledger.get(this.tenant);
    const prior = ledger.find((r) => r.request_key === reqKey);

    if ((route === "status" || prior) && (!agent.active || this.now >= agent.expires)) {
      throw new HttpError(ROLE);
    }

    if (route === "status") {
      this.expirePending();
      if (!prior) throw new HttpError(MISSING);
      const resolved = ledger.find((r) => r.request_key === `resolved-${prior.seq}`);
      return JSON.parse(resolved ? resolved.payload : prior.payload);
    }

    const [rawTool, rawResource] = b.target();
    const fp = digest(`${rawTool}/${rawResource}`);
    if (prior) {
      if (prior.fingerprint === fp) return JSON.parse(prior.payload);
      throw new HttpError(CONFLICT);
    }

    const d = this.evaluate(agent, rawTool, rawResource, "call", 0, 0);
    const tool = TOOLS.includes(rawTool) ? rawTool : "unknown";
    const resource = validTarget(tool, rawResource) ? rawResource : "unknown";
    const deadline = d.decision === "review" ? this.now + 900 : 0;

    if (d.decision === "review") {
      this.expirePending();
      if (this.db.queue.get(this.tenant).size >= 1000) throw new HttpError(LIMIT);
    }

    const event = this.append(
      "call",
      agent.id,
      {
        agent: agent.id,
        tool,
        resource,
        deadline,
        ...d,
      },
      [reqKey, fp]
    );
    if (d.decision === "review") {
      this.db.queue.get(this.tenant).add(event.seq);
    }
    return event;
  }
}

// Mirrors src/demo.rs populate() bit-for-bit
function populateDemo(gateway, adminKey, now) {
  const specs = [
    ["Atlas Support", ["catalog.read", "ticket.create"]],
    ["Beacon Research", ["catalog.read"]],
    ["Ledger Analyst", ["catalog.read", "ticket.create", "report.export"]],
    ["Nova Triage", ["catalog.read", "ticket.create"]],
    ["Pulse Monitor", ["catalog.read"]],
    ["Orbit Reports", ["catalog.read", "ticket.create", "report.export"]],
  ];
  const keys = specs.map(([name, scopes]) => {
    const res = gateway.handle(
      adminKey,
      "register",
      JSON.stringify({ name, hours: 168, scopes }),
      now - 90000
    );
    return res.key;
  });

  let counter = 0;
  const targets = [
    ["runbook", "handbook"],
    ["billing", "incident"],
    ["daily", "weekly"],
  ];
  const request = (at, index, kind, pending) => {
    counter += 1;
    const target = targets[kind][counter % 2];
    const tool = TOOLS[kind];
    const rid = `sample-${String(counter).padStart(5, "0")}`;
    const item = gateway.handle(
      keys[index],
      "call",
      JSON.stringify({ request_id: rid, tool, resource: target }),
      at
    );
    if (item.decision === "review" && !pending) {
      const action = counter % 5 === 0 ? "reject" : "approve";
      gateway.handle(
        adminKey,
        "review",
        JSON.stringify({ action, seq: item.seq }),
        at + 1
      );
    }
  };

  let x = 73;
  const draw = () => {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    return x >>> 8;
  };

  const hourly = [
    6, 9, 7, 12, 8, 15, 20, 13, 18, 26, 22, 29, 24, 31, 20, 17, 25, 35, 27, 38,
    32, 23, 28, 14,
  ];
  for (let hour = 0; hour < hourly.length; hour++) {
    const count = hourly[hour];
    for (let i = 0; i < count; i++) {
      const roll = draw() % 100;
      const tool = roll <= 67 ? 0 : roll <= 86 ? 1 : 2;
      const at =
        now - 86400 + hour * 3600 + Math.floor(((2 * i + 1) * 1550) / count);
      request(at, draw() % 6, tool, false);
    }
  }

  const pendingSpecs = [
    [3, 1],
    [5, 2],
    [0, 0],
    [1, 2],
    [2, 1],
    [4, 0],
    [0, 1],
    [5, 0],
    [1, 1],
    [3, 0],
  ];
  for (let n = 0; n < pendingSpecs.length; n++) {
    const [i, j] = pendingSpecs[n];
    request(now - 450 + 48 * n, i, j, true);
  }
}

function validHttpsOrigin(origin) {
  if (typeof origin !== "string" || !origin.startsWith("https://")) return false;
  const authority = origin.slice("https://".length);
  if (/[/?#@\\]/.test(authority)) return false;
  const colonIdx = authority.indexOf(":");
  const host = colonIdx === -1 ? authority : authority.slice(0, colonIdx);
  const port = colonIdx === -1 ? null : authority.slice(colonIdx + 1);
  if (host.length > 253 || !host.includes(".")) return false;
  const labelsOk = host
    .split(".")
    .every(
      (label) =>
        label.length >= 1 &&
        label.length <= 63 &&
        /^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/.test(label)
    );
  if (!labelsOk) return false;
  if (port !== null) {
    if (!/^\d+$/.test(port)) return false;
    const n = Number(port);
    if (!Number.isInteger(n) || n < 1 || n > 65535) return false;
  }
  return true;
}

class RateWindow {
  constructor() {
    this.windowStart = Date.now();
    this.total = 0;
    this.keys = new Map();
  }
  admit(id) {
    const nowMs = Date.now();
    if (nowMs - this.windowStart >= 60_000) {
      this.windowStart = nowMs;
      this.total = 0;
      this.keys.clear();
    }
    if (this.total >= 600) return false;
    this.total += 1;
    const keyHash = digest(id);
    const next = (this.keys.get(keyHash) || 0) + 1;
    this.keys.set(keyHash, next);
    return next <= 120;
  }
}

function originAllowed(req, publicOrigin) {
  const origin = req.headers.origin;
  if (!origin) return true;
  if (typeof origin !== "string") return false;
  if (publicOrigin) return origin === publicOrigin;
  let parsed;
  try {
    parsed = new URL(origin);
  } catch {
    return false;
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return false;
  const fwdHost = req.headers["x-forwarded-host"];
  const rawExpected =
    (typeof fwdHost === "string" ? fwdHost.split(",")[0].trim() : "") ||
    (typeof req.headers.host === "string" ? req.headers.host.trim() : "");
  if (!rawExpected) return false;
  return parsed.host.toLowerCase() === rawExpected.toLowerCase();
}

// Configure gateway mode: defaults to synthetic demo unless operator keys are explicitly supplied
const publicOrigin = process.env.AT_PUBLIC_ORIGIN || "";
if (publicOrigin && !validHttpsOrigin(publicOrigin)) {
  throw new Error("invalid HTTPS AT_PUBLIC_ORIGIN");
}

const store = new InMemoryStore();
let adminKeys = process.env.AT_ADMINS || "";
if (adminKeys && process.env.AT_ADMINS_FILE) {
  throw new Error("set exactly one operator credential source");
}
if (!adminKeys && process.env.AT_ADMINS_FILE) {
  const file = process.env.AT_ADMINS_FILE;
  if (!path.isAbsolute(file)) {
    throw new Error("AT_ADMINS_FILE must be an absolute path");
  }
  const stat = fs.statSync(file);
  if (!stat.isFile() || stat.size > MAX_ADMINS_FILE_BYTES) {
    throw new Error("operator credential file unavailable");
  }
  adminKeys = fs.readFileSync(file, "utf8").trim();
}
const demoMode = !adminKeys;
let demoKey = null;
if (demoMode) {
  demoKey = `northstar.${randomHex()}`;
  adminKeys = demoKey;
}
const gateway = new Gateway(store, adminKeys);
if (demoMode) {
  populateDemo(gateway, demoKey, nowSec());
} else {
  for (const key of adminKeys.split(",")) {
    gateway.handle(key.trim(), "verify", "{}", nowSec());
  }
}

const rateWindow = new RateWindow();

const STATIC_FILES = {
  "/": ["text/html; charset=utf-8", path.join(WEB_DIR, "index.html")],
  "/app.js": ["text/javascript; charset=utf-8", path.join(WEB_DIR, "app.js")],
  "/style.css": ["text/css; charset=utf-8", path.join(WEB_DIR, "style.css")],
};

function sendJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    ...SECURE_HEADERS,
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
  });
  res.end(body);
}

function readBody(req) {
  const declared = req.headers["content-length"];
  if (declared !== undefined) {
    if (typeof declared !== "string" || !/^\d+$/.test(declared)) {
      return Promise.reject(new HttpError(BAD));
    }
    const len = Number(declared);
    if (!Number.isSafeInteger(len) || len < 1 || len > BODY_LIMIT) {
      return Promise.reject(new HttpError([413, "invalid length"]));
    }
  }
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;
    const fail = (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    };
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > BODY_LIMIT) {
        fail(new HttpError([413, "invalid length"]));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (settled) return;
      if (total === 0) {
        fail(new HttpError([413, "invalid length"]));
        return;
      }
      try {
        const text = UTF8_DECODER.decode(Buffer.concat(chunks));
        settled = true;
        resolve(text);
      } catch {
        fail(new HttpError(BAD));
      }
    });
    req.on("error", () => fail(new HttpError(BAD)));
  });
}

const server = http.createServer(async (req, res) => {
  try {
    if (req.headers.upgrade) {
      sendJson(res, 400, { error: "invalid request" });
      return;
    }
    const reqUrl = new URL(req.url || "/", "http://localhost");
    const pathname = reqUrl.pathname;

    if (req.method === "GET" || req.method === "HEAD") {
      if (pathname === "/favicon.ico") {
        res.writeHead(204, SECURE_HEADERS);
        res.end();
        return;
      }
      if (pathname === "/healthz") {
        sendJson(res, 200, { status: "ok" });
        return;
      }
      if (pathname === "/readyz") {
        store.ready();
        sendJson(res, 200, { status: "ready" });
        return;
      }
      const staticEntry = Object.hasOwn(STATIC_FILES, pathname)
        ? STATIC_FILES[pathname]
        : null;
      if (staticEntry) {
        const [mime, filePath] = staticEntry;
        const data = await fs.promises.readFile(filePath);
        res.writeHead(200, {
          ...SECURE_HEADERS,
          "Content-Type": mime,
          "Content-Length": data.length,
        });
        res.end(req.method === "HEAD" ? undefined : data);
        return;
      }
      sendJson(res, 404, { error: "not found" });
      return;
    }

    if (!pathname.startsWith("/api/")) {
      sendJson(res, 404, { error: "not found" });
      return;
    }
    if (req.method !== "POST") {
      sendJson(res, 400, { error: "invalid request" });
      return;
    }
    if (!originAllowed(req, publicOrigin)) {
      sendJson(res, 403, { error: "invalid host or origin" });
      return;
    }
    const contentType = (req.headers["content-type"] || "")
      .split(";")[0]
      .trim()
      .toLowerCase();
    if (contentType !== "application/json") {
      sendJson(res, 415, { error: "JSON required" });
      return;
    }

    const raw = await readBody(req);
    const route = pathname.slice("/api/".length);
    if (route === "demo") {
      if (!rateWindow.admit(`demo:${req.socket.remoteAddress || "local"}`)) {
        sendJson(res, 429, { error: "request rate exceeded" });
        return;
      }
      if (raw.trim() !== "{}") {
        sendJson(res, 400, { error: "invalid request" });
        return;
      }
      sendJson(res, 200, { key: demoKey });
      return;
    }

    const authHeader = req.headers.authorization || "";
    if (!authHeader.startsWith("Bearer ")) {
      sendJson(res, 401, { error: "sign in required" });
      return;
    }
    const key = authHeader.slice("Bearer ".length);
    if (!rateWindow.admit(key)) {
      sendJson(res, 429, { error: "request rate exceeded" });
      return;
    }
    const result = gateway.handle(key, route, raw, nowSec());
    sendJson(res, 200, result);
  } catch (err) {
    if (err instanceof HttpError) {
      sendJson(res, err.status, { error: err.reason });
      return;
    }
    sendJson(res, 500, { error: "gateway unavailable" });
  }
});

server.headersTimeout = 5000;
server.requestTimeout = 10000;
server.keepAliveTimeout = 5000;

const PORT = Number(process.env.PORT) || 3000;
const HOST = "0.0.0.0";
server.listen(PORT, HOST, () => {
  console.log(`AgentTrust OS running at http://${HOST}:${PORT}/ (${demoMode ? "synthetic demo" : "configured"} mode)`);
});
