use super::*;
use std::{env, time::Duration};

pub(super) async fn probe(agents: &[Agent], parallel: u8) -> bool {
    if parallel != 1
        || !agents.contains(&Agent::Codex)
        || env::var("FUNFLEET_WRITES").as_deref() != Ok("1")
        || env::var("FUNFLEET_PROJECT").as_deref() != Ok("1")
    {
        return false;
    }
    let Ok(image) = env::var("FUNFLEET_WRITE_IMAGE") else {
        return false;
    };
    let name = format!("funfleet-probe-{}", uuid::Uuid::new_v4());
    let Ok(mut cmd) = funfleet_core::offline_container(&image, &name, true) else {
        return false;
    };
    cmd.args([
        "--rm",
        "--entrypoint=/usr/local/bin/node",
        &image,
        "-e",
        include_str!("isolation_probe.cjs"),
    ]);
    let passed = matches!(funfleet_core::capture(cmd,"",4096,Duration::from_secs(20)).await,
        Ok((true,output)) if output.trim()=="isolated");
    if !passed {
        let mut cleanup = tokio::process::Command::new("/usr/bin/docker");
        cleanup.env_clear().args(["rm", "-f", &name]);
        let _ = funfleet_core::capture(cleanup, "", 4096, Duration::from_secs(10)).await;
        eprintln!("Write isolation unavailable, continuing read-only");
    }
    passed
}
