use super::*;
use reqwest::{Client, Url};
use std::{env, path::PathBuf, time::Duration};
use tokio::{process::Command, time::sleep};

async fn execute(root: PathBuf, task: Task) -> Report {
    let mut cmd = Command::new(task.agent.name());
    cmd.current_dir(root);
    for key in [
        "FUNFLEET_TOKEN",
        "FUNFLEET_RUNNERS",
        "FUNFLEET_RUNNER_TOKEN",
    ] {
        cmd.env_remove(key);
    }
    match task.agent {
        Agent::Codex => cmd.args(["exec", "--ephemeral", "--sandbox", "read-only", "-"]),
        Agent::Claude => cmd.args(["-p", "--tools", "", "--no-session-persistence"]),
    };
    let (success, output) =
        funfleet_core::capture(cmd, &task.prompt, 65536, Duration::from_secs(300))
            .await
            .unwrap_or_else(|e| (false, e.to_string()));
    Report {
        id: task.id,
        success,
        output,
    }
}

pub async fn runner(root: PathBuf) -> Result<(), Error> {
    let token = env::var("FUNFLEET_RUNNER_TOKEN")?;
    let base =
        Url::parse(&env::var("FUNFLEET_URL").unwrap_or_else(|_| "http://127.0.0.1:7310".into()))?;
    if base.scheme() != "https"
        && !(base.scheme() == "http" && base.host_str() == Some("127.0.0.1"))
    {
        return Err("remote runners require HTTPS".into());
    }
    let endpoint = base.join("/api/v1/poll")?;
    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(6))
        .build()?;
    let mut agents = vec![];
    for agent in [Agent::Codex, Agent::Claude] {
        let mut check = Command::new(agent.name());
        check
            .arg("--version")
            .env_remove("FUNFLEET_RUNNER_TOKEN")
            .env_remove("FUNFLEET_TOKEN")
            .env_remove("FUNFLEET_RUNNERS");
        if matches!(
            funfleet_core::capture(check, "", 4096, Duration::from_secs(5)).await,
            Ok((true, _))
        ) {
            agents.push(agent)
        }
    }
    if agents.is_empty() {
        return Err("no supported agents found on PATH".into());
    }
    let mut pending = Poll {
        agents,
        busy: false,
        report: None,
    };
    let mut worker: Option<tokio::task::JoinHandle<Report>> = None;
    loop {
        if worker.as_ref().is_some_and(|w| w.is_finished()) {
            pending.report = Some(worker.take().unwrap().await?);
            pending.busy = false;
        }
        let response = client
            .post(endpoint.clone())
            .bearer_auth(&token)
            .json(&pending)
            .send()
            .await;
        match response {
            Ok(r) if r.status().is_success() => {
                if let Ok(next) = r.json::<Option<Task>>().await {
                    pending.report = None;
                    if let Some(task) = next
                        && worker.is_none()
                    {
                        pending.busy = true;
                        worker = Some(tokio::spawn(execute(root.clone(), task)));
                    }
                }
            }
            Ok(r) if r.status() == 401 => return Err("runner unauthorized".into()),
            _ => eprintln!("Hub unavailable, retrying"),
        }
        sleep(Duration::from_secs(2)).await;
    }
}
