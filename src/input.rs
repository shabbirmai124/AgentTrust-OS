//! Parse a deliberately small JSON schema with the operating system SQLite JSON parser.
use crate::{sqlite::Sqlite, AppResult, BAD};
use std::collections::BTreeMap;
pub const TOOLS: [&str; 3] = ["catalog.read", "ticket.create", "report.export"];
pub fn scopes(mask: u8) -> String {
    let values: Vec<_> = TOOLS
        .iter()
        .enumerate()
        .filter(|(n, _)| mask & (1 << n) != 0)
        .map(|(_, v)| format!("\"{v}\""))
        .collect();
    format!("[{}]", values.join(","))
}
pub fn tenant_name(t: &str) -> bool {
    (1..=32).contains(&t.len())
        && t.as_bytes()[0].is_ascii_lowercase()
        && t.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}
pub fn identifier(t: &str) -> bool {
    t.bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
}
pub struct Body(BTreeMap<String, (String, String)>);
impl Body {
    pub fn parse(db: &Sqlite, text: &str) -> AppResult<Self> {
        if !text.trim().starts_with('{') || text.contains("\\u0000") || text.contains('\0') {
            return Err(BAD);
        }
        if db.query("SELECT json_valid($1)", &[text])?[0][0] != "1" {
            return Err(BAD);
        }
        let mut map = BTreeMap::new();
        for r in db.query(
            "SELECT key,type,coalesce(value,'') FROM json_each($1)",
            &[text],
        )? {
            if map
                .insert(r[0].clone(), (r[1].clone(), r[2].clone()))
                .is_some()
            {
                return Err(BAD);
            }
        }
        Ok(Self(map))
    }
    pub fn fields(&self, names: &[&str]) -> AppResult<()> {
        if names.len() != self.0.len() || names.iter().any(|n| !self.0.contains_key(*n)) {
            Err(BAD)
        } else {
            Ok(())
        }
    }
    fn field(&self, key: &str, kind: &str) -> AppResult<&str> {
        self.0
            .get(key)
            .filter(|(t, _)| t == kind)
            .map(|(_, v)| v.as_str())
            .ok_or(BAD)
    }
    pub fn text(&self, k: &str) -> AppResult<&str> {
        self.field(k, "text")
    }
    pub fn number(&self, k: &str) -> AppResult<u64> {
        self.field(k, "integer")?.parse().map_err(|_| BAD)
    }
    pub fn mask(&self, db: &Sqlite) -> AppResult<u8> {
        let mut mask = 0;
        for r in db.query(
            "SELECT type,coalesce(value,'') FROM json_each($1)",
            &[self.field("scopes", "array")?],
        )? {
            let bit = 1 << TOOLS.iter().position(|t| *t == r[1]).ok_or(BAD)?;
            if r[0] != "text" || mask & bit != 0 {
                return Err(BAD);
            }
            mask |= bit;
        }
        if mask == 0 {
            Err(BAD)
        } else {
            Ok(mask)
        }
    }
    pub fn target(&self) -> AppResult<(&str, &str)> {
        let (t, r) = (self.text("tool")?, self.text("resource")?);
        if !(1..=32).contains(&t.len())
            || !(1..=32).contains(&r.len())
            || !t.bytes().all(|b| b.is_ascii_lowercase() || b == b'.')
            || !r.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
        {
            return Err(BAD);
        }
        Ok((t, r))
    }
}
#[test]
fn reject_duplicates_and_extra_fields() {
    let db = Sqlite::open(":memory:").unwrap();
    assert!(Body::parse(&db, r#"{"a":"a","a":"b"}"#).is_err());
    assert!(Body::parse(&db, r#"{"a":true}"#)
        .unwrap()
        .fields(&[])
        .is_err());
    assert!(Body::parse(&db, r#"{"seq":true}"#)
        .unwrap()
        .number("seq")
        .is_err());
}
