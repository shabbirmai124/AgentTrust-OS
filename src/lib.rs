#![forbid(unsafe_code)]
//! Pure authorization decisions and the fixed synthetic tool catalog.
//! Only the authenticated coordinator supplies mode, scope, approval and expiry.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    Allow,
    Review,
    Deny,
}

#[derive(Clone, Copy)]
enum Tool {
    Catalog,
    Ticket,
    Report,
}
impl Tool {
    fn resolve(name: &str, resource: &str) -> Option<Self> {
        match (name, resource) {
            ("catalog.read", "runbook" | "handbook") => Some(Self::Catalog),
            ("ticket.create", "billing" | "incident") => Some(Self::Ticket),
            ("report.export", "daily" | "weekly") => Some(Self::Report),
            _ => None,
        }
    }
    fn mask(self) -> u8 {
        match self {
            Self::Catalog => 1,
            Self::Ticket => 2,
            Self::Report => 4,
        }
    }
    fn run(self, resource: &str) -> &'static str {
        match (self, resource) {
            (Self::Catalog, "runbook") => "Check service status and page the on-call team",
            (Self::Catalog, "handbook") => "Escalate billing disputes to the account owner",
            (Self::Ticket, "billing") => "Billing ticket recorded",
            (Self::Ticket, "incident") => "Incident ticket recorded",
            (Self::Report, "daily") => "Daily fixture total 12",
            (Self::Report, "weekly") => "Weekly fixture total 84",
            _ => unreachable!("resource validated before dispatch"),
        }
    }
}
pub fn valid_target(tool: &str, resource: &str) -> bool {
    Tool::resolve(tool, resource).is_some()
}
pub fn fixture(tool: &str, resource: &str) -> Option<&'static str> {
    Tool::resolve(tool, resource).map(|t| t.run(resource))
}
pub struct Input<'a> {
    pub mode: &'a str,
    pub active: bool,
    pub now: u64,
    pub expires: u64,
    pub scopes: u8,
    pub tool: &'a str,
    pub resource: &'a str,
    pub rule: &'a str,
    pub revision: u64,
    pub bound: u64,
    pub deadline: u64,
}
#[derive(Debug)]
pub struct Decision(pub Verdict, pub &'static str, pub &'static str);
fn deny(reason: &'static str) -> Decision {
    Decision(Verdict::Deny, reason, "-")
}
pub fn authorize(i: &Input<'_>) -> Decision {
    if !matches!(i.mode, "call" | "preview" | "approve" | "reject") {
        return deny("invalid_mode");
    }
    if i.mode == "reject" {
        return deny("rejected");
    }
    if !i.active {
        return deny("revoked");
    }
    if i.now >= i.expires {
        return deny("expired");
    }
    let Some(t) = Tool::resolve(i.tool, i.resource) else {
        return deny("unknown_target");
    };
    if i.scopes > 7 || i.scopes & t.mask() == 0 {
        return deny("missing_scope");
    }
    if !matches!(i.rule, "allow" | "review") {
        return deny("policy_block");
    }
    let gated = i.rule == "review" || !matches!(t, Tool::Catalog);
    if i.mode == "approve" {
        if i.now >= i.deadline {
            return deny("review_expired");
        }
        if i.bound != i.revision || !gated {
            return deny("policy_changed");
        }
        return Decision(Verdict::Allow, "approved", "-");
    }
    if gated {
        return Decision(Verdict::Review, "human_required", "-");
    }
    Decision(Verdict::Allow, "in_scope", "-")
}

pub fn evaluate(i: &Input<'_>) -> Decision {
    let mut d = authorize(i);
    if d.0 == Verdict::Allow && i.mode != "preview" {
        d.2 = fixture(i.tool, i.resource).expect("checked target");
    }
    d
}
#[cfg(test)]
fn process(line: &str) -> Decision {
    let fields: Vec<_> = line.split_whitespace().collect();
    let [mode, active, now, expires, scopes, tool, resource, rule, revision, bound, deadline] =
        fields.as_slice()
    else {
        return deny("invalid_record");
    };
    let (Ok(now), Ok(expires), Ok(scopes), Ok(revision), Ok(bound), Ok(deadline)) = (
        now.parse(),
        expires.parse(),
        scopes.parse(),
        revision.parse(),
        bound.parse(),
        deadline.parse(),
    ) else {
        return deny("invalid_record");
    };
    evaluate(&Input {
        mode,
        active: *active == "1",
        now,
        expires,
        scopes,
        tool,
        resource,
        rule,
        revision,
        bound,
        deadline,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    fn run(s: &str) -> Decision {
        process(s)
    }
    #[test]
    fn read() {
        assert_ne!(
            run("call 1 1 100 1 catalog.read runbook allow 1 0 0").2,
            "-"
        )
    }
    #[test]
    fn unknown() {
        assert_eq!(
            run("call 1 1 100 7 report.export raw allow 1 0 0").1,
            "unknown_target"
        )
    }
    #[test]
    fn preview() {
        assert_eq!(
            run("preview 1 1 100 7 catalog.read handbook allow 1 0 0").2,
            "-"
        )
    }
    #[test]
    fn floor() {
        assert_eq!(
            run("call 1 1 100 7 ticket.create billing allow 1 0 0").0,
            Verdict::Review
        )
    }
    #[test]
    fn approved() {
        assert_ne!(
            run("approve 1 1 100 4 report.export weekly review 1 1 9").2,
            "-"
        )
    }
    #[test]
    fn stale() {
        assert_eq!(
            run("approve 1 1 100 7 report.export daily review 2 1 9").1,
            "policy_changed"
        )
    }
    #[test]
    fn expiry() {
        assert_eq!(
            run("approve 1 9 100 7 ticket.create incident review 2 2 9").1,
            "review_expired"
        )
    }
    #[test]
    fn revoked() {
        assert_eq!(
            run("approve 0 1 100 7 ticket.create billing review 2 2 9").1,
            "revoked"
        )
    }
    #[test]
    fn malformed() {
        for s in [
            "",
            "call",
            "approve 1 1 -1 7 ticket.create billing allow 1 1 2",
        ] {
            assert_eq!(run(s).0, Verdict::Deny)
        }
    }
    #[test]
    fn exhaustive_scopes() {
        for mask in 0..8 {
            for (t, bit) in [
                ("catalog.read handbook", 1),
                ("ticket.create billing", 2),
                ("report.export daily", 4),
            ] {
                for rule in ["allow", "review", "deny", "bogus"] {
                    let d = run(&format!("call 1 1 5 {mask} {t} {rule} 1 0 0"));
                    if mask & bit == 0 || !matches!(rule, "allow" | "review") {
                        assert_eq!(d.0, Verdict::Deny)
                    }
                    if d.0 != Verdict::Allow {
                        assert_eq!(d.2, "-")
                    }
                }
            }
        }
    }
}
