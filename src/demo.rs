use crate::{
    input::{scopes, Body, TOOLS},
    AppResult, Gateway,
};
/// Seed via the same Rust request coordinator as real calls. Only the timestamps differ.
pub fn populate(g: &Gateway, admin: &str, now: u64) -> AppResult<()> {
    let mut keys = Vec::new();
    for (name, mask) in [
        ("Atlas Support", 3),
        ("Beacon Research", 1),
        ("Ledger Analyst", 7),
        ("Nova Triage", 3),
        ("Pulse Monitor", 1),
        ("Orbit Reports", 7),
    ] {
        let raw = format!(
            r#"{{"name":"{name}","hours":168,"scopes":{}}}"#,
            scopes(mask)
        );
        let res = g.handle(admin, "register", &raw, now - 90000)?;
        keys.push(Body::parse(&g.db.json, &res)?.text("key")?.to_owned());
    }
    let mut counter = 0;
    let mut request = |at: u64, index: usize, kind: usize, pending: bool| -> AppResult<()> {
        counter += 1;
        let target = [
            ["runbook", "handbook"],
            ["billing", "incident"],
            ["daily", "weekly"],
        ][kind][counter % 2];
        let tool = TOOLS[kind];
        let body = format!(
            r#"{{"request_id":"sample-{counter:05}","tool":"{tool}","resource":"{target}"}}"#
        );
        let res = g.handle(&keys[index], "call", &body, at)?;
        let item = Body::parse(&g.db.json, &res)?;
        if item.text("decision")? == "review" && !pending {
            let action = if counter % 5 == 0 {
                "reject"
            } else {
                "approve"
            };
            g.handle(
                admin,
                "review",
                &format!(r#"{{"action":"{action}","seq":{}}}"#, item.number("seq")?),
                at + 1,
            )?;
        }
        Ok(())
    };
    let mut x = 73u32;
    let mut draw = || {
        x = x.wrapping_mul(1664525).wrapping_add(1013904223);
        (x >> 8) as usize
    };
    for (hour, count) in [
        6, 9, 7, 12, 8, 15, 20, 13, 18, 26, 22, 29, 24, 31, 20, 17, 25, 35, 27, 38, 32, 23, 28, 14,
    ]
    .into_iter()
    .enumerate()
    {
        for i in 0..count {
            let tool = match draw() % 100 {
                0..=67 => 0,
                68..=86 => 1,
                _ => 2,
            };
            request(
                now - 86400 + (hour as u64) * 3600 + (2 * i + 1) * 1550 / count,
                draw() % 6,
                tool,
                false,
            )?;
        }
    }
    for (n, (i, j)) in [
        (3, 1),
        (5, 2),
        (0, 0),
        (1, 2),
        (2, 1),
        (4, 0),
        (0, 1),
        (5, 0),
        (1, 1),
        (3, 0),
    ]
    .into_iter()
    .enumerate()
    {
        request(now - 450 + 48 * n as u64, i, j, true)?;
    }
    Ok(())
}
