//! Bounded Docker lifecycle for a fixed catalog. No untrusted code or network.
use crate::{platform::random, AppResult};
use std::{
    io::Read,
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
const FAILED: (u16, &str) = (503, "sandbox unavailable");
const IMAGE: &str = "agenttrust-worker:local";
const MAX_OUTPUT: u64 = 4096;

pub fn image_id(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn docker() -> Command {
    let mut command = Command::new("docker");
    command.env_clear();
    // The Docker client needs its own configuration and user-local socket.
    // Application credentials and database variables never enter its environment.
    for name in [
        "PATH",
        "SystemRoot",
        "WINDIR",
        "HOME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "TEMP",
        "TMP",
        "XDG_RUNTIME_DIR",
        "DOCKER_HOST",
        "DOCKER_CONTEXT",
        "DOCKER_CONFIG",
        "DOCKER_CERT_PATH",
        "DOCKER_TLS_VERIFY",
    ] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    command
}

fn bounded(command: &mut Command, timeout: Duration) -> AppResult<String> {
    let mut child = command.spawn().map_err(|_| FAILED)?;
    let stdout = child.stdout.take().ok_or(FAILED)?;
    let (tx, rx) = mpsc::sync_channel(1);
    let reader = thread::Builder::new().spawn(move || {
        let mut bytes = Vec::new();
        let result = stdout.take(MAX_OUTPUT + 1).read_to_end(&mut bytes);
        let _ = tx.send(result.map(|_| bytes));
    });
    if reader.is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return Err(FAILED);
    }
    let until = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < until => thread::sleep(Duration::from_millis(15)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(FAILED);
            }
        }
    };
    if !status.success() {
        return Err(FAILED);
    }
    let out = rx
        .recv_timeout(until.saturating_duration_since(Instant::now()))
        .map_err(|_| FAILED)?
        .map_err(|_| FAILED)?;
    if out.len() as u64 > MAX_OUTPUT {
        return Err(FAILED);
    }
    String::from_utf8(out).map_err(|_| FAILED)
}

fn isolated(tool: &str, resource: &str, expected: &str) -> AppResult<()> {
    let image = std::env::var("AT_WORKER_IMAGE").unwrap_or_else(|_| IMAGE.to_owned());
    if !image_id(&image) && image != IMAGE {
        return Err(FAILED);
    }
    let name = format!("agenttrust-{}", &random()[..24]);
    let owner = random();
    let label = format!("com.agenttrust.run={owner}");
    let created = bounded(
        docker().args([
            "container",
            "create",
            "--name",
            &name,
            "--label",
            "com.agenttrust.worker=true",
            "--label",
            &label,
            "--pull=never",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--memory=64m",
            "--memory-swap=64m",
            "--cpus=0.5",
            "--pids-limit=16",
            "--user",
            "65532:65532",
            "--log-driver=none",
            &image,
            "--fixture",
            tool,
            resource,
        ]),
        Duration::from_secs(5),
    );
    // Never remove a container using only its name. A failed create can
    // reflect a name collision, a timeout, or a daemon failure.
    let id = match created {
        Ok(value) if container_id(value.trim()) => value.trim().to_owned(),
        _ => {
            let found = bounded(
                docker().args([
                    "container",
                    "inspect",
                    "--format",
                    r#"{{.Id}} {{index .Config.Labels "com.agenttrust.run"}}"#,
                    &name,
                ]),
                Duration::from_secs(2),
            );
            let matched = found.as_deref().ok();
            if let Some(id) = matched.and_then(|s| owned_container(s, &owner)) {
                remove(id)?;
                return Err(FAILED);
            }
            eprintln!("AgentTrust could not confirm worker creation for {name}");
            return Err(FAILED);
        }
    };
    let result = bounded(
        docker().args(["container", "start", "--attach", &id]),
        Duration::from_secs(5),
    )
    .and_then(|output| {
        let state = bounded(
            docker().args([
                "container",
                "inspect",
                "--format",
                "{{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}",
                &id,
            ]),
            Duration::from_secs(2),
        )?;
        check_result(&output, expected, &state)
    });
    remove(&id)?;
    result
}

fn container_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

fn owned_container<'a>(inspection: &'a str, owner: &str) -> Option<&'a str> {
    let (id, label) = inspection.trim().split_once(' ')?;
    (container_id(id) && label == owner).then_some(id)
}

fn remove(id: &str) -> AppResult<()> {
    if bounded(
        docker().args(["container", "rm", "--force", id]),
        Duration::from_secs(3),
    )
    .is_err()
    {
        eprintln!("AgentTrust sandbox cleanup requires inspection for {id}");
        return Err(FAILED);
    }
    Ok(())
}

fn check_result(output: &str, expected: &str, state: &str) -> AppResult<()> {
    if output.trim() == expected && state.trim() == "exited 0 false" {
        Ok(())
    } else {
        Err(FAILED)
    }
}

pub fn run(i: &agenttrust::Input<'_>) -> AppResult<agenttrust::Decision> {
    let mut verdict = agenttrust::authorize(i);
    if verdict.0 != agenttrust::Verdict::Allow || i.mode == "preview" {
        return Ok(verdict);
    }
    let expected = agenttrust::fixture(i.tool, i.resource).ok_or(FAILED)?;
    match std::env::var("AT_SANDBOX").as_deref() {
        Ok("docker") => isolated(i.tool, i.resource, expected)?,
        Ok("fixture") | Err(std::env::VarError::NotPresent) => {}
        _ => return Err(FAILED),
    }
    verdict.2 = expected;
    Ok(verdict)
}

pub fn probe() -> AppResult<()> {
    isolated(
        "catalog.read",
        "runbook",
        agenttrust::fixture("catalog.read", "runbook").unwrap(),
    )
}

#[test]
fn confirm_worker_identity_and_exit() {
    let id = "a".repeat(64);
    let record = format!("{id} run-1");
    assert_eq!(owned_container(&record, "run-1"), Some(id.as_str()));
    assert_eq!(owned_container(&record, "run-2"), None);
    assert_eq!(owned_container("short run-1", "run-1"), None);
    assert!(check_result("ok\n", "ok", "exited 0 false\n").is_ok());
    for state in ["running 0 false", "exited 1 false", "exited 0 true", ""] {
        assert!(check_result("ok", "ok", state).is_err());
    }
    assert!(check_result("wrong", "ok", "exited 0 false").is_err());
}

#[test]
fn image_pinning() {
    assert!(image_id(&format!("sha256:{}", "a".repeat(64))));
    for v in ["agenttrust-worker:local", "--privileged", "sha256:x"] {
        assert!(!image_id(v));
    }
}
#[test]
fn bounded_child_output() {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.arg("--list")
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    assert!(bounded(&mut cmd, Duration::from_secs(5)).is_ok());
}
