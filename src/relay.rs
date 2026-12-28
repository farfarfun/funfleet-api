use crate::Error;
use std::{env, process::Stdio};
use tokio::process::Command;

pub(super) async fn run() -> Result<(), Error> {
    let name = env::var("FUNFLEET_TUNNEL")
        .map_err(|_| "set FUNFLEET_TUNNEL to the configured Cloudflare tunnel name or UUID")?;
    if name.is_empty()
        || name.starts_with('-')
        || name.len() > 128
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
    {
        return Err("invalid named tunnel".into());
    }
    let config = env::var_os("FUNFLEET_TUNNEL_CONFIG").map(std::path::PathBuf::from);
    if let Some(path) = &config {
        if !path.is_absolute() || !path.is_file() {
            return Err("FUNFLEET_TUNNEL_CONFIG must be an absolute file path".into());
        }
        let valid = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            cloudflared(Some(path))
                .args(["ingress", "validate"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status(),
        )
        .await??;
        if !valid.success() {
            return Err("invalid Cloudflare tunnel ingress configuration".into());
        }
    }
    let mut child = cloudflared(config.as_deref())
        .args(["--protocol", "http2", "run", &name])
        .spawn()?;

    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let shutdown = async {
        #[cfg(unix)]
        tokio::select! {_=terminate.recv()=>{},_=tokio::signal::ctrl_c()=>{}}
        #[cfg(not(unix))]
        let _ = tokio::signal::ctrl_c().await;
    };
    tokio::select! {
        status=child.wait()=>Err(format!("named tunnel exited: {}",status?).into()),
        _=shutdown=>{child.kill().await?;Ok(())}
    }
}

fn cloudflared(config: Option<&std::path::Path>) -> Command {
    let mut cmd = Command::new("cloudflared");
    cmd.env_clear().stdin(Stdio::null()).kill_on_drop(true);
    for key in [
        "PATH",
        "HOME",
        "USERPROFILE",
        "SystemRoot",
        "APPDATA",
        "LOCALAPPDATA",
        "TEMP",
        "TMPDIR",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
    ] {
        if let Some(value) = env::var_os(key) {
            cmd.env(key, value);
        }
    }
    cmd.arg("tunnel");
    if let Some(path) = config {
        cmd.arg("--config").arg(path);
    }
    cmd
}
