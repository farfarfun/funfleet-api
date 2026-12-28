use std::{
    io,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::process::Command;

pub(super) fn valid(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 96
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

pub(super) fn pool() -> Option<PathBuf> {
    let path = PathBuf::from(std::env::var_os("FUNFLEET_WORKTREE_ROOT")?);
    if !path.is_absolute() || !path.is_dir() {
        return None;
    }
    path.canonicalize().ok()
}

async fn git(root: &Path, args: &[&str]) -> io::Result<String> {
    let mut cmd = Command::new("git");
    cmd.current_dir(root)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args([
            "--no-pager",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
        ])
        .args(args);
    let (ok, text) = funfleet_core::capture(cmd, "", 65536, Duration::from_secs(45)).await?;
    if !ok {
        return Err(io::Error::other("worktree operation failed"));
    }
    Ok(text.trim_end().to_string())
}

pub(super) async fn prepare(root: &Path, name: &str, resume: bool) -> io::Result<PathBuf> {
    let invalid = || io::Error::other("unavailable or mismatched worktree");
    let pool = pool().ok_or_else(invalid)?;
    if !valid(name) || !root.join(".git").exists() || pool.starts_with(root) {
        return Err(invalid());
    }
    let path = pool.join(name);
    let branch = format!("funfleet-{name}");
    if !resume {
        if path.try_exists()? || path.is_symlink() {
            return Err(invalid());
        }
        git(
            root,
            &[
                "worktree",
                "add",
                "-b",
                &branch,
                path.to_str().ok_or_else(invalid)?,
                "HEAD",
            ],
        )
        .await?;
    }
    if path.is_symlink() || path.canonicalize()? != path || !path.join(".git").is_file() {
        return Err(invalid());
    }
    let common = ["rev-parse", "--path-format=absolute", "--git-common-dir"];
    if git(&path, &common).await? != git(root, &common).await?
        || git(&path, &["symbolic-ref", "--short", "HEAD"]).await? != branch
    {
        return Err(invalid());
    }
    Ok(path)
}
