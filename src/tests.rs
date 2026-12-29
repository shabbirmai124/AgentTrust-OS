use crate::{input::Body, platform::random, Gateway, Store};
const CREATE: &str = r#"{"name":"Atlas","hours":1,"scopes":["catalog.read","ticket.create"]}"#;
const READ: &str = r#"{"request_id":"read-only-1","tool":"catalog.read","resource":"handbook"}"#;
const TICKET: &str = r#"{"request_id":"new-case-1","tool":"ticket.create","resource":"incident"}"#;
const OK: &str = r#"{"seq":2,"action":"approve"}"#;
const CHANGE: &str = r#"{"revision":1,"tool":"catalog.read","rule":"deny"}"#;

struct Lab {
    g: Gateway,
    op: String,
    other: String,
    key: String,
    id: String,
}
impl Lab {
    fn from(db: Store) -> Self {
        let op = format!("a{}.{}", &random()[..12], random());
        let other = format!("b{}.{}", &random()[..12], random());
        let g = Gateway::new(db, &format!("{op},{other}")).unwrap();
        let data = g.handle(&op, "register", CREATE, 10).unwrap();
        let body = Body::parse(&g.db.json, &data).unwrap();
        let key = body.text("key").unwrap().into();
        let id = body.text("id").unwrap().into();
        Self {
            g,
            op,
            other,
            key,
            id,
        }
    }
    fn new() -> Self {
        Self::from(Store::open(":memory:", None).unwrap())
    }
    fn call(&self, json: &str) -> String {
        self.g.handle(&self.key, "call", json, 11).unwrap()
    }
    fn op(&self, route: &str, json: &str) -> String {
        self.g.handle(&self.op, route, json, 12).unwrap()
    }
    fn pending(&self) {
        let result = self.call(TICKET);
        assert!(result.contains("human_required"));
        assert!(result.contains("\"output\":null"));
    }
}
#[test]
fn actor_separation() {
    let a = Lab::new();
    assert_eq!(a.g.handle(&a.key, "snapshot", "{}", 20).unwrap_err().0, 403);
    assert_eq!(a.g.handle(&a.op, "call", READ, 20).unwrap_err().0, 403);
    assert_eq!(a.g.handle("invalid", "call", READ, 20).unwrap_err().0, 401);
}
#[test]
fn cross_tenant_isolation() {
    let a = Lab::new();
    a.pending();
    let response = a.g.handle(&a.other, "snapshot", "{}", 20).unwrap();
    assert!(!response.contains(&a.id));
    assert!(a.g.handle(&a.other, "review", OK, 20).is_err());
    assert!(a.op("review", OK).contains("approved"));
}
#[test]
fn closed_approval_single_use() {
    let a = Lab::new();
    a.pending();
    assert!(a.op("review", OK).contains("ticket recorded"));
    assert_eq!(a.g.handle(&a.op, "review", OK, 13).unwrap_err().0, 409);
    let after =
        a.g.handle(&a.key, "status", r#"{"request_id":"new-case-1"}"#, 13)
            .unwrap();
    assert!(after.contains("approved"));
}
#[test]
fn rejection_is_terminal() {
    let a = Lab::new();
    a.pending();
    assert!(a
        .op("review", &OK.replace("approve", "reject"))
        .contains("rejected"));
    assert!(a.g.handle(&a.op, "review", OK, 13).is_err());
}
#[test]
fn stale_revision() {
    let a = Lab::new();
    a.pending();
    a.op("policy", CHANGE);
    assert!(a.op("review", OK).contains("policy_changed"));
    assert!(a.g.handle(&a.op, "policy", CHANGE, 17).is_err());
    assert!(a.call(READ).contains("policy_block"));
}
#[test]
fn prevent_rule_downgrade() {
    let a = Lab::new();
    assert!(a
        .g
        .handle(
            &a.op,
            "policy",
            &CHANGE
                .replace("catalog.read", "ticket.create")
                .replace("deny", "allow"),
            12
        )
        .is_err());
}
#[test]
fn revocation_rechecked() {
    let a = Lab::new();
    a.pending();
    a.op("revoke", &format!(r#"{{"agent":"{}"}}"#, a.id));
    assert!(a.op("review", OK).contains("revoked"));
    assert!(a.call(READ).contains("revoked"));
}
#[test]
fn approval_and_credential_expiries() {
    let a = Lab::new();
    a.pending();
    assert!(a
        .g
        .handle(&a.op, "review", OK, 911)
        .unwrap()
        .contains("review_expired"));
    assert!(a
        .g
        .handle(&a.key, "call", READ, 3610)
        .unwrap()
        .contains("expired"));
}
#[test]
fn exactly_one_receipt() {
    let a = Lab::new();
    assert_eq!(a.call(READ), a.call(READ));
    assert_eq!(
        a.g.handle(&a.key, "call", &READ.replace("handbook", "runbook"), 12)
            .unwrap_err()
            .0,
        409
    );
    assert!(a.op("verify", "{}").contains("\"events\":2"));
}
#[test]
fn no_raw_unknowns_or_credentials() {
    let a = Lab::new();
    a.call(&READ.replace("handbook", "secret"));
    let s = a.op("snapshot", "{}");
    assert!(s.contains("unknown_target"));
    for value in ["secret", "read-only-1", &a.key, &a.op, "key_digest"] {
        assert!(!s.contains(value))
    }
}
#[test]
fn strict_fields() {
    let a = Lab::new();
    for bad in [
        READ.replace("{", "{\"approved\":true,"),
        READ.replace("handbook", "handbook\\u0000xx"),
        READ.replace("handbook", "bad value"),
    ] {
        assert_eq!(a.g.handle(&a.key, "call", &bad, 13).unwrap_err().0, 400);
    }
}
#[test]
fn dry_replay() {
    let a = Lab::new();
    a.call(READ);
    let seq = r#"{"seq":2}"#;
    assert!(a.op("replay", seq).contains("\"output\":null"));
    a.op("policy", CHANGE);
    assert!(a.op("replay", seq).contains("policy_block"));
    assert!(a.op("verify", "{}").contains("\"events\":3"));
}
#[test]
fn reject_corrupt_ledger() {
    let a = Lab::new();
    a.call(READ);
    a.g.db
        .q("UPDATE ledger SET checksum='changed' WHERE seq=1", &[])
        .unwrap();
    assert_eq!(a.g.handle(&a.op, "verify", "{}", 12).unwrap_err().0, 409);
}
#[test]
fn rollback_failed_append() {
    let a = Lab::new();
    a.pending();
    a.g.db.json.script("CREATE TRIGGER unavailable BEFORE INSERT ON ledger BEGIN SELECT RAISE(ABORT,'offline'); END;").unwrap();
    assert_eq!(a.g.handle(&a.op, "review", OK, 12).unwrap_err().0, 503);
    a.g.db.json.script("DROP TRIGGER unavailable;").unwrap();
    assert!(a.op("review", OK).contains("approved"));
}
#[test]
fn demo_reconciles() {
    let g = Gateway::new(
        Store::open(":memory:", None).unwrap(),
        &format!("lab.{}", "b".repeat(64)),
    )
    .unwrap();
    let key = format!("lab.{}", "b".repeat(64));
    crate::demo::populate(&g, &key, 100000).unwrap();
    assert_eq!(
        g.db.q("SELECT count(*) FROM queue", &[]).unwrap()[0][0],
        "4"
    );
    assert!(g.handle(&key, "verify", "{}", 100000).is_ok());
}
#[cfg(feature = "postgres")]
#[test]
#[ignore = "requires AT_TEST_DATABASE_URL on migrated disposable test database"]
fn postgres_rls() {
    let dsn = std::env::var("AT_TEST_DATABASE_URL").unwrap();
    let a = Lab::from(Store::open(":memory:", Some(&dsn)).unwrap());
    a.pending();
    assert!(a.op("review", OK).contains("approved"));
    let t = a.other.split_once('.').unwrap().0;
    a.g.db
        .transaction(t, || {
            assert!(a.g.db.q("SELECT tenant FROM ledger", &[])?.is_empty());
            Ok(())
        })
        .unwrap();
    let first = a.op.split_once('.').unwrap().0;
    assert!(a
        .g
        .db
        .transaction(t, || a.g.db.q(
            "INSERT INTO identities VALUES($1,'x','xx','test',1,9,1)",
            &[first]
        ))
        .is_err());
}

#[cfg(feature = "postgres")]
#[test]
#[ignore = "only for the disposable CI database with the drift probe installed"]
fn postgres_rejects_extra_policy() {
    let dsn = std::env::var("AT_TEST_DATABASE_URL").unwrap();
    assert!(matches!(
        Store::open(":memory:", Some(&dsn)),
        Err((503, "unsafe PostgreSQL runtime privileges or migration"))
    ));
}

#[test]
fn expired_queue_is_closed_and_status_reports_denial() {
    let lab = Lab::new();
    lab.pending();
    let status = lab
        .g
        .handle(&lab.key, "status", r#"{"request_id":"new-case-1"}"#, 912)
        .unwrap();
    assert!(status.contains("review_expired"));
    assert!(status.contains(r#""actor":"system""#));
    assert!(lab
        .g
        .handle(&lab.op, "snapshot", "{}", 912)
        .unwrap()
        .contains(r#""pending":[]"#));
    assert!(lab.g.handle(&lab.op, "review", OK, 912).is_err());
    assert!(lab
        .g
        .handle(&lab.op, "verify", "{}", 912)
        .unwrap()
        .contains(r#""events":3"#));
}
#[test]
fn expiry_does_not_rebind_next_review() {
    let lab = Lab::new();
    lab.pending();
    let next = TICKET.replace("new-case-1", "new-case-2");
    let response = lab.g.handle(&lab.key, "call", &next, 912).unwrap();
    assert!(response.contains(r#""seq":4"#));
    assert!(lab
        .g
        .handle(&lab.op, "review", r#"{"seq":4,"action":"approve"}"#, 913)
        .unwrap()
        .contains("approved"));
}
