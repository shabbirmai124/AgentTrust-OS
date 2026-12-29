use crate::{
    input::{identifier, scopes, tenant_name, Body, TOOLS},
    platform::{digest, random},
    store::Store,
    AppResult, BAD, DB_ERROR,
};
use agenttrust::{Decision, Input, Verdict};
use std::collections::HashMap;
const AUTH: (u16, &str) = (401, "invalid credential");
const ROLE: (u16, &str) = (403, "wrong credential role");
const MISSING: (u16, &str) = (404, "unknown record");
const CONFLICT: (u16, &str) = (409, "state changed or request conflict");
const LIMIT: (u16, &str) = (429, "workspace capacity reached");
const AGENT_COLUMNS: &str = "SELECT id,name,mask,expires,active FROM identities WHERE tenant=$1";
pub struct Gateway {
    pub db: Store,
    admins: HashMap<String, String>,
}
struct Agent {
    id: String,
    name: String,
    mask: u8,
    expires: u64,
    active: bool,
}
fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |diff, (x, y)| diff | (x ^ y)) == 0
}
fn num(x: &str) -> AppResult<u64> {
    x.parse().map_err(|_| DB_ERROR)
}
impl Agent {
    fn load(r: &[String]) -> AppResult<Self> {
        Ok(Self {
            id: r[0].clone(),
            name: r[1].clone(),
            mask: r[2].parse().map_err(|_| DB_ERROR)?,
            expires: num(&r[3])?,
            active: r[4] == "1",
        })
    }
    fn json(&self) -> String {
        format!(
            r#"{{"id":"{}","name":"{}","scopes":{},"active":{},"expires":{}}}"#,
            self.id,
            self.name,
            scopes(self.mask),
            self.active,
            self.expires
        )
    }
}
struct Session<'a> {
    db: &'a Store,
    tenant: &'a str,
    now: u64,
    revision: u64,
    rules: [String; 3],
    seq: u64,
    head: String,
}
fn decision(d: &Decision) -> String {
    let text = match d.0 {
        Verdict::Allow => "allow",
        Verdict::Review => "review",
        Verdict::Deny => "deny",
    };
    let output = if d.2 == "-" {
        "null".to_owned()
    } else {
        format!("\"{}\"", d.2)
    };
    format!(
        r#""decision":"{text}","reason":"{}","output":{output}"#,
        d.1
    )
}
fn checksum(tenant: &str, prev: &str, key: &str, fp: &str, payload: &str) -> String {
    digest(&format!("{tenant}\n{prev}\n{key}\n{fp}\n{payload}"))
}
impl Gateway {
    pub fn new(db: Store, keys: &str) -> AppResult<Self> {
        let mut admins = HashMap::new();
        for key in keys.split(',') {
            let (tenant, secret) = key.split_once('.').ok_or(AUTH)?;
            if !tenant_name(tenant)
                || !(40..=100).contains(&secret.len())
                || !identifier(secret)
                || admins.insert(tenant.to_owned(), digest(key)).is_some()
            {
                return Err(AUTH);
            }
            db.transaction(tenant, || {
                db.q(
                    "INSERT INTO accounts(tenant) VALUES($1) ON CONFLICT(tenant) DO NOTHING",
                    &[tenant],
                )
            })?;
        }
        Ok(Self { db, admins })
    }
    pub fn handle(&self, key: &str, route: &str, raw: &str, now: u64) -> AppResult<String> {
        self.handle_at(key, route, raw, Some(now))
    }
    pub fn handle_live(&self, key: &str, route: &str, raw: &str) -> AppResult<String> {
        self.handle_at(key, route, raw, None)
    }
    fn handle_at(
        &self,
        key: &str,
        route: &str,
        raw: &str,
        clock: Option<u64>,
    ) -> AppResult<String> {
        let (t, secret) = key.split_once('.').ok_or(AUTH)?;
        if !tenant_name(t) || !identifier(secret) || !(40..=100).contains(&secret.len()) {
            return Err(AUTH);
        }
        let hash = digest(key);
        let admin = constant_eq(self.admins.get(t).ok_or(AUTH)?.as_bytes(), hash.as_bytes());
        let body = Body::parse(&self.db.json, raw)?;
        self.db.transaction(t,||{
     let now=clock.unwrap_or_else(crate::now);
     let account=self.db.row("SELECT revision,read_rule,ticket_rule,export_rule,seq,head FROM accounts WHERE tenant=$1",&[t])?.ok_or(DB_ERROR)?;
     let mut s=Session{db:&self.db,tenant:t,now,revision:num(&account[0])?,rules:[account[1].clone(),account[2].clone(),account[3].clone()],seq:num(&account[4])?,head:account[5].clone()};
     if admin {s.operator(route,&body)}
     else{
       let row=self.db.row(&format!("{AGENT_COLUMNS} AND key_digest=$2"),&[t,&hash])?.ok_or(AUTH)?;
       s.agent_request(route,&body,Agent::load(&row)?)
     }
   })
    }
}
impl Session<'_> {
    fn get(&self, id: &str) -> AppResult<Agent> {
        let row = self
            .db
            .row(&format!("{AGENT_COLUMNS} AND id=$2"), &[self.tenant, id])?
            .ok_or(MISSING)?;
        Agent::load(&row)
    }
    fn evaluate(
        &self,
        a: &Agent,
        tool: &str,
        resource: &str,
        mode: &str,
        bound: u64,
        deadline: u64,
    ) -> AppResult<Decision> {
        let rule = TOOLS
            .iter()
            .position(|v| *v == tool)
            .map(|i| self.rules[i].as_str())
            .unwrap_or("deny");
        crate::sandbox::run(&Input {
            mode,
            active: a.active,
            now: self.now,
            expires: a.expires,
            scopes: a.mask,
            tool,
            resource,
            rule,
            revision: self.revision,
            bound,
            deadline,
        })
    }
    fn append(
        &mut self,
        kind: &str,
        actor: &str,
        fields: &str,
        request: Option<(&str, &str)>,
    ) -> AppResult<String> {
        self.seq += 1;
        let seq = self.seq.to_string();
        let generated = format!("event-{seq}");
        let (key, fp) = request.unwrap_or((&generated, "-"));
        // Only validated ASCII identifiers, enums, numbers and built-in output strings reach this serializer.
        let payload = format!(
            r#"{{"seq":{seq},"at":{},"revision":{},"kind":"{kind}","actor":"{actor}",{fields}}}"#,
            self.now, self.revision
        );
        let hash = checksum(self.tenant, &self.head, key, fp, &payload);
        self.db.q("INSERT INTO ledger(tenant,seq,request_key,fingerprint,payload,checksum) VALUES($1,$2,$3,$4,$5,$6)",&[self.tenant,&seq,key,fp,&payload,&hash])?;
        self.db.q(
            "UPDATE accounts SET seq=$2,head=$3 WHERE tenant=$1",
            &[self.tenant, &seq, &hash],
        )?;
        self.head = hash;
        Ok(payload)
    }
    fn verify(&self) -> AppResult<String> {
        let mut head = "root".to_string();
        let mut seq = 0;
        loop {
            let batch=self.db.q("SELECT seq,request_key,fingerprint,payload,checksum FROM ledger WHERE tenant=$1 AND seq>$2 ORDER BY seq LIMIT 256",&[self.tenant,&seq.to_string()])?;
            if batch.is_empty() {
                break;
            }
            for r in batch {
                seq += 1;
                head = checksum(self.tenant, &head, &r[1], &r[2], &r[3]);
                if num(&r[0])? != seq || r[4] != head {
                    return Err((409, "ledger mismatch"));
                }
            }
        }
        if head != self.head || seq != self.seq {
            return Err((409, "ledger head mismatch"));
        }
        Ok(format!(
            r#"{{"verified":true,"events":{seq},"head":"{head}"}}"#
        ))
    }
    /// Resolve expired reviews without executing tools. Transaction serialization
    /// makes expiry and explicit review mutually exclusive.
    fn expire_pending(&mut self) -> AppResult<()> {
        let rows=self.db.q("SELECT l.payload FROM queue q JOIN ledger l ON l.tenant=q.tenant AND l.seq=q.seq WHERE q.tenant=$1 ORDER BY q.seq",&[self.tenant])?;
        for row in rows {
            let b = Body::parse(&self.db.json, &row[0])?;
            if b.number("deadline")? > self.now {
                continue;
            }
            let seq = b.number("seq")?.to_string();
            let agent = self.get(b.text("agent")?)?;
            let (tool, resource) = b.target()?;
            self.db.q(
                "DELETE FROM queue WHERE tenant=$1 AND seq=$2",
                &[self.tenant, &seq],
            )?;
            let fields = format!(
                r#""agent":"{}","parent":{seq},"tool":"{tool}","resource":"{resource}","decision":"deny","reason":"review_expired","output":null"#,
                agent.id
            );
            self.append(
                "resolution",
                "system",
                &fields,
                Some((&format!("resolved-{seq}"), "-")),
            )?;
        }
        Ok(())
    }
    fn snapshot(&self) -> AppResult<String> {
        let t = self.tenant;
        let agents = self
            .db
            .q(&format!("{AGENT_COLUMNS} ORDER BY name"), &[t])?
            .iter()
            .map(|r| Agent::load(r).map(|a| a.json()))
            .collect::<AppResult<Vec<_>>>()?
            .join(",");
        let rows = |sql: &str| -> AppResult<String> {
            Ok(self
                .db
                .q(sql, &[t])?
                .iter()
                .map(|r| r[0].as_str())
                .collect::<Vec<_>>()
                .join(","))
        };
        let events =
            rows("SELECT payload FROM ledger WHERE tenant=$1 ORDER BY seq DESC LIMIT 1000")?;
        let pending=rows("SELECT l.payload FROM queue q JOIN ledger l ON l.tenant=q.tenant AND l.seq=q.seq WHERE q.tenant=$1 ORDER BY q.seq")?;
        Ok(format!(
            r#"{{"tenant":"{t}","now":{},"revision":{},"rules":{{"catalog.read":"{}","ticket.create":"{}","report.export":"{}"}},"agents":[{agents}],"pending":[{pending}],"events":[{events}]}}"#,
            self.now, self.revision, self.rules[0], self.rules[1], self.rules[2]
        ))
    }
    fn operator(&mut self, route: &str, b: &Body) -> AppResult<String> {
        let t = self.tenant;
        match route {
            "snapshot" => {
                b.fields(&[])?;
                self.expire_pending()?;
                self.snapshot()
            }
            "verify" => {
                b.fields(&[])?;
                self.verify()
            }
            "register" => {
                b.fields(&["name", "scopes", "hours"])?;
                let name = b.text("name")?;
                let hours = b.number("hours")?;
                let mask = b.mask(&self.db.json)?;
                if !(2..=32).contains(&name.len())
                    || name.trim() != name
                    || !name.as_bytes()[0].is_ascii_alphabetic()
                    || !name
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b" -".contains(&c))
                    || !(1..=720).contains(&hours)
                {
                    return Err(BAD);
                }
                if self
                    .db
                    .row(
                        "SELECT 1 FROM identities WHERE tenant=$1 AND lower(name)=lower($2)",
                        &[t, name],
                    )?
                    .is_some()
                {
                    return Err(CONFLICT);
                }
                if self
                    .db
                    .row(
                        "SELECT 1 FROM identities WHERE tenant=$1 LIMIT 1 OFFSET 999",
                        &[t],
                    )?
                    .is_some()
                {
                    return Err(LIMIT);
                }
                let key = format!("{t}.{}", random());
                let id = format!("ag_{}", &random()[..24]);
                let exp = self.now + hours * 3600;
                self.db.q("INSERT INTO identities(tenant,id,name,key_digest,mask,expires) VALUES($1,$2,$3,$4,$5,$6)",&[t,&id,name,&digest(&key),&mask.to_string(),&exp.to_string()])?;
                self.append(
                    "register",
                    "operator",
                    &format!(
                        r#""agent":"{id}","scopes":{},"expires":{exp}"#,
                        scopes(mask)
                    ),
                    None,
                )?;
                Ok(format!(r#"{{"key":"{key}","id":"{id}"}}"#))
            }
            "revoke" => {
                b.fields(&["agent"])?;
                let a = self.get(b.text("agent")?)?;
                if !a.active {
                    return Err(CONFLICT);
                }
                self.db.q(
                    "UPDATE identities SET active=0 WHERE tenant=$1 AND id=$2",
                    &[t, &a.id],
                )?;
                self.append(
                    "revoke",
                    "operator",
                    &format!(r#""agent":"{}""#, a.id),
                    None,
                )
            }
            "policy" => {
                b.fields(&["revision", "tool", "rule"])?;
                if self.revision != b.number("revision")? {
                    return Err(CONFLICT);
                }
                let tool = b.text("tool")?;
                let rule = b.text("rule")?;
                let i = TOOLS.iter().position(|v| *v == tool).ok_or(BAD)?;
                if !(matches!(rule, "review" | "deny") || i == 0 && rule == "allow") {
                    return Err(BAD);
                }
                let col = ["read_rule", "ticket_rule", "export_rule"][i];
                self.db.q(
                    &format!("UPDATE accounts SET revision=revision+1,{col}=$2 WHERE tenant=$1"),
                    &[t, rule],
                )?;
                self.revision += 1;
                self.append(
                    "policy",
                    "operator",
                    &format!(
                        r#""tool":"{tool}","rule":"{rule}","previous":"{}""#,
                        self.rules[i]
                    ),
                    None,
                )
            }
            "simulate" => {
                b.fields(&["agent", "tool", "resource"])?;
                let (tool, r) = b.target()?;
                let result =
                    self.evaluate(&self.get(b.text("agent")?)?, tool, r, "preview", 0, 0)?;
                Ok(format!("{{{}}}", decision(&result)))
            }
            "review" | "replay" => {
                let review = route == "review";
                let mode = if review {
                    b.fields(&["seq", "action"])?;
                    match b.text("action")? {
                        m @ ("approve" | "reject") => m,
                        _ => return Err(BAD),
                    }
                } else {
                    b.fields(&["seq"])?;
                    "preview"
                };
                let n = b.number("seq")?;
                if n == 0 || n > self.seq {
                    return Err(CONFLICT);
                }
                let seq = n.to_string();
                let row = self
                    .db
                    .row(
                        "SELECT payload FROM ledger WHERE tenant=$1 AND seq=$2",
                        &[t, &seq],
                    )?
                    .ok_or(MISSING)?;
                let prior = Body::parse(&self.db.json, &row[0])?;
                if prior.text("kind")? != "call" || (review && prior.text("decision")? != "review")
                {
                    return Err(BAD);
                }
                if review
                    && self
                        .db
                        .row("SELECT 1 FROM queue WHERE tenant=$1 AND seq=$2", &[t, &seq])?
                        .is_none()
                {
                    return Err(CONFLICT);
                }
                let agent = self.get(prior.text("agent")?)?;
                let (tool, r) = prior.target()?;
                let result = self.evaluate(
                    &agent,
                    tool,
                    r,
                    mode,
                    prior.number("revision")?,
                    prior.number("deadline")?,
                )?;
                if !review {
                    return Ok(format!("{{{}}}", decision(&result)));
                }
                self.db
                    .q("DELETE FROM queue WHERE tenant=$1 AND seq=$2", &[t, &seq])?;
                let fields = format!(
                    r#""agent":"{}","parent":{seq},"tool":"{tool}","resource":"{r}",{}"#,
                    agent.id,
                    decision(&result)
                );
                self.append(
                    "resolution",
                    "operator",
                    &fields,
                    Some((&format!("resolved-{seq}"), "-")),
                )
            }
            "call" | "status" => Err(ROLE),
            _ => Err(MISSING),
        }
    }
    fn agent_request(&mut self, route: &str, b: &Body, a: Agent) -> AppResult<String> {
        match route {
            "call" => b.fields(&["request_id", "tool", "resource"])?,
            "status" => b.fields(&["request_id"])?,
            _ => return Err(ROLE),
        }
        let rid = b.text("request_id")?;
        if !(8..=80).contains(&rid.len()) || !identifier(rid) {
            return Err(BAD);
        }
        let key = digest(&format!("{}/{rid}", a.id));
        let prior = self.db.row(
            "SELECT seq,fingerprint,payload FROM ledger WHERE tenant=$1 AND request_key=$2",
            &[self.tenant, &key],
        )?;
        if (route == "status" || prior.is_some()) && (!a.active || self.now >= a.expires) {
            return Err(ROLE);
        }
        if route == "status" {
            self.expire_pending()?;
            let original = prior.ok_or(MISSING)?;
            let res = self.db.row(
                "SELECT payload FROM ledger WHERE tenant=$1 AND request_key=$2",
                &[self.tenant, &format!("resolved-{}", original[0])],
            )?;
            return Ok(res.map_or_else(|| original[2].clone(), |r| r[0].clone()));
        }
        let (tool, resource) = b.target()?;
        let fp = digest(&format!("{tool}/{resource}"));
        if let Some(r) = prior {
            return if r[1] == fp {
                Ok(r[2].clone())
            } else {
                Err(CONFLICT)
            };
        }
        let d = self.evaluate(&a, tool, resource, "call", 0, 0)?;
        let tool = if TOOLS.contains(&tool) {
            tool
        } else {
            "unknown"
        };
        let resource = if agenttrust::valid_target(tool, resource) {
            resource
        } else {
            "unknown"
        };
        let deadline = if d.0 == Verdict::Review {
            self.now + 900
        } else {
            0
        };
        let fields = format!(
            r#""agent":"{}","tool":"{tool}","resource":"{resource}","deadline":{deadline},{}"#,
            a.id,
            decision(&d)
        );
        if d.0 == Verdict::Review {
            self.expire_pending()?;
            if self
                .db
                .row(
                    "SELECT 1 FROM queue WHERE tenant=$1 LIMIT 1 OFFSET 999",
                    &[self.tenant],
                )?
                .is_some()
            {
                return Err(LIMIT);
            }
        }
        let event = self.append("call", &a.id, &fields, Some((&key, &fp)))?;
        if d.0 == Verdict::Review {
            self.db.q(
                "INSERT INTO queue(tenant,seq) VALUES($1,$2)",
                &[self.tenant, &self.seq.to_string()],
            )?;
        }
        Ok(event)
    }
}
