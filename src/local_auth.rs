use super::{Error, runner};
use std::{
    env, fs,
    io::{self, IsTerminal, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::PathBuf,
};

fn path(create: bool) -> Result<Option<PathBuf>, Error> {
    let Some(home) = env::var_os("HOME").map(PathBuf::from) else {
        return Ok(None);
    };
    if !home.is_absolute() {
        return Ok(None);
    }
    let dir = home.join(".funfleet");
    if create
        && let Err(e) = fs::DirBuilder::new().mode(0o700).create(&dir)
        && e.kind() != io::ErrorKind::AlreadyExists
    {
        return Err(e.into());
    }
    let meta = match dir.symlink_metadata() {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    // SAFETY: geteuid has no arguments or memory preconditions.
    if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
        return Err("expected a private ~/.funfleet directory (0700)".into());
    }
    Ok(Some(dir.join("console-auth.json")))
}

pub(super) fn saved(origin: &str) -> Result<Option<String>, Error> {
    let Some(path) = path(false)? else {
        return Ok(None);
    };
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let meta = file.metadata()?;
    // SAFETY: geteuid has no arguments or memory preconditions.
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o077 != 0
        || meta.len() > 8192
    {
        return Err("unsafe saved console credentials".into());
    }
    let data: serde_json::Value = serde_json::from_reader(file.take(8193))
        .map_err(|_| "invalid saved console credentials")?;
    if data["origin"] != origin {
        return Ok(None);
    }
    Ok(data["token"].as_str().map(String::from))
}

pub fn auth_logout() -> Result<(), Error> {
    if let Some(path) = path(false)?
        && let Err(e) = fs::remove_file(path)
        && e.kind() != io::ErrorKind::NotFound
    {
        return Err(e.into());
    }
    println!("Cleared saved console credentials. Environment tokens still apply.");
    Ok(())
}

fn prompt(origin: &str) -> Result<String, Error> {
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Err("auth login requires a terminal; set FUNFLEET_TOKEN for automation".into());
    }
    // SAFETY: fd 0 is a terminal. Only read the initialized attributes on success.
    let mut state = std::mem::MaybeUninit::uninit();
    if unsafe { libc::tcgetattr(0, state.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let original = unsafe { state.assume_init() };
    let mut hidden = original;
    hidden.c_lflag &= !(libc::ECHO | libc::ICANON | libc::ISIG);
    hidden.c_cc[libc::VMIN] = 1;
    hidden.c_cc[libc::VTIME] = 0;
    let apply = |mode: &libc::termios| -> io::Result<()> {
        // SAFETY: mode points to attributes read from this terminal.
        if unsafe { libc::tcsetattr(0, libc::TCSAFLUSH, mode) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    };
    apply(&hidden)?;
    eprint!(
        "Save a plaintext console token for {origin} in ~/.funfleet/console-auth.json (0600). Enter token: "
    );
    let mut bytes = Vec::new();
    let read = (|| -> io::Result<()> {
        for b in io::stdin().lock().bytes() {
            match b? {
                10 | 13 => return Ok(()),
                8 | 127 => {
                    bytes.pop();
                }
                b @ 33..=126 if bytes.len() < 4096 => bytes.push(b),
                _ => break,
            }
        }
        Err(io::Error::other("token entry cancelled or invalid"))
    })();
    apply(&original)?;
    eprintln!();
    read?;
    if bytes.is_empty() {
        return Err("empty token".into());
    }
    Ok(String::from_utf8(bytes)?)
}

pub fn auth_login() -> Result<(), Error> {
    let (_, url) = runner::connection()?;
    let origin = url.origin().ascii_serialization();
    let token = prompt(&origin)?;
    let path = path(true)?.ok_or("set an absolute HOME")?;
    let tmp = path.with_extension(uuid::Uuid::new_v4().to_string());
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let data = serde_json::json!({"origin":origin,"token":token}).to_string();
    if let Err(e) = file
        .write_all(data.as_bytes())
        .and_then(|_| file.sync_all())
        .and_then(|_| fs::rename(&tmp, path))
    {
        let _ = fs::remove_file(tmp);
        return Err(e.into());
    }
    println!("Console token saved for {origin}. Environment tokens take priority.");
    Ok(())
}
