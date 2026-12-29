mod demo;
mod gateway;
mod http;
mod input;
mod platform;
#[cfg(feature = "postgres")]
mod postgres;
mod sandbox;
mod sqlite;
mod store;
#[cfg(test)]
mod tests;

use gateway::Gateway;
use std::{
    env,
    net::TcpListener,
    time::{SystemTime, UNIX_EPOCH},
};
use store::Store;
type AppResult<T> = Result<T, (u16, &'static str)>;
const DB_ERROR: (u16, &str) = (503, "storage unavailable");
const BAD: (u16, &str) = (400, "invalid request");
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_secs()
}
fn start() -> AppResult<()> {
    let mut args = env::args().skip(1);
    let mut demo = false;
    let mut production = false;
    let mut port = 8741u16;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--demo" => demo = true,
            "--production" => production = true,
            "--port" => port = args.next().ok_or(BAD)?.parse().map_err(|_| BAD)?,
            "--new-key" => {
                let tenant = args.next().ok_or(BAD)?;
                if !input::tenant_name(&tenant) {
                    return Err(BAD);
                }
                println!("{tenant}.{}", platform::random());
                return Ok(());
            }
            "--fixture" => {
                let (tool, resource) = (args.next().ok_or(BAD)?, args.next().ok_or(BAD)?);
                println!("{}", agenttrust::fixture(&tool, &resource).ok_or(BAD)?);
                return Ok(());
            }
            "--help" => {
                println!("agenttrust [--demo | --production] [--port NUMBER] | --new-key TENANT");
                return Ok(());
            }
            _ => return Err(BAD),
        }
    }
    if !matches!(
        env::var("AT_SANDBOX").as_deref(),
        Ok("fixture" | "docker") | Err(env::VarError::NotPresent)
    ) {
        return Err((400, "invalid AT_SANDBOX"));
    }
    if production && demo {
        return Err((400, "production cannot enable demo"));
    }
    let public_origin = env::var("AT_PUBLIC_ORIGIN").ok();
    if let Some(origin) = &public_origin {
        if !http::valid_https_origin(origin) || demo {
            return Err((400, "invalid HTTPS public origin"));
        }
    }
    if production
        && (env::var("AT_SANDBOX").as_deref() != Ok("docker")
            || !env::var("AT_WORKER_IMAGE").is_ok_and(|s| sandbox::image_id(&s))
            || public_origin.is_none()
            || env::var_os("AT_DATABASE_URL").is_none())
    {
        return Err((
            400,
            "production requires PostgreSQL, pinned Docker worker and HTTPS origin",
        ));
    }
    if demo && env::var("AT_SANDBOX").as_deref() == Ok("docker") {
        return Err((400, "use fixture mode for demo"));
    }
    let listener =
        TcpListener::bind(("127.0.0.1", port)).map_err(|_| (503, "cannot bind local port"))?;
    let (gateway, public) = if demo {
        let key = format!("northstar.{}", platform::random());
        let gateway = Gateway::new(Store::open(":memory:", None)?, &key)?;
        demo::populate(&gateway, &key, now())?;
        (gateway, Some(key))
    } else {
        let keys = match (env::var("AT_ADMINS"), env::var_os("AT_ADMINS_FILE")) {
            (Ok(value), None) => value,
            (Err(env::VarError::NotPresent), Some(file)) => {
                let path = std::path::PathBuf::from(file);
                if !path.is_absolute() {
                    return Err(BAD);
                }
                let content = std::fs::read_to_string(path)
                    .map_err(|_| (400, "operator credential file unavailable"))?;
                if content.len() > 32768 {
                    return Err(BAD);
                }
                content.trim().to_owned()
            }
            _ => return Err((400, "set exactly one operator credential source")),
        };
        let dsn = env::var_os("AT_DATABASE_URL")
            .map(|s| s.into_string().map_err(|_| DB_ERROR))
            .transpose()?;
        let path = env::var("AT_SQLITE_PATH").unwrap_or_else(|_| "agenttrust-v2.sqlite".into());
        if path.is_empty() {
            return Err(DB_ERROR);
        }
        let gateway = Gateway::new(
            Store::open_profile(&path, dsn.as_deref(), production)?,
            &keys,
        )?;
        for key in keys.split(',') {
            gateway.handle(key, "verify", "{}", now())?;
        }
        if production {
            sandbox::probe()?;
        }
        (gateway, None)
    };
    println!("http://{}/", listener.local_addr().map_err(|_| DB_ERROR)?);
    http::serve(listener, gateway, public, public_origin, production);
    Ok(())
}
fn main() {
    if let Err((_, message)) = start() {
        eprintln!("AgentTrust OS: {message}");
        std::process::exit(1)
    }
}
