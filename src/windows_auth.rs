use super::{Error, runner};
use std::{
    io::{self, IsTerminal, Read},
    ptr, slice,
};
use windows_sys::Win32::{
    Foundation::ERROR_NOT_FOUND, Security::Credentials::*, System::Console::*,
};

fn target(origin: &str) -> Vec<u16> {
    format!("FunFleet/console/{origin}")
        .encode_utf16()
        .chain([0])
        .collect()
}

pub(super) fn saved(origin: &str) -> Result<Option<String>, Error> {
    let mut raw = ptr::null_mut();
    // SAFETY: target is nul terminated. CredReadW returns one allocation released by CredFree.
    if unsafe { CredReadW(target(origin).as_ptr(), CRED_TYPE_GENERIC, 0, &mut raw) } == 0 {
        let err = io::Error::last_os_error();
        return if err.raw_os_error() == Some(ERROR_NOT_FOUND as i32) {
            Ok(None)
        } else {
            Err(err.into())
        };
    }
    let bytes = unsafe {
        let value = &*raw;
        let bytes = if value.CredentialBlob.is_null() || value.CredentialBlobSize == 0 {
            None
        } else {
            Some(
                slice::from_raw_parts(value.CredentialBlob, value.CredentialBlobSize as usize)
                    .to_vec(),
            )
        };
        CredFree(raw.cast());
        bytes
    };
    let token = String::from_utf8(bytes.ok_or("empty console credential")?)
        .map_err(|_| "invalid console credential")?;
    Ok(Some(token))
}

fn store(origin: &str, token: &mut [u8]) -> Result<(), Error> {
    let mut name = target(origin);
    let credential = CREDENTIALW {
        Type: CRED_TYPE_GENERIC,
        TargetName: name.as_mut_ptr(),
        CredentialBlobSize: token.len().try_into()?,
        CredentialBlob: token.as_mut_ptr(),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        ..Default::default()
    };
    // SAFETY: name and token remain live for the synchronous call.
    if unsafe { CredWriteW(&credential, 0) } == 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

fn remove(origin: &str) -> Result<(), Error> {
    // SAFETY: target is nul terminated and valid for the call.
    if unsafe { CredDeleteW(target(origin).as_ptr(), CRED_TYPE_GENERIC, 0) } == 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_NOT_FOUND as i32) {
            return Err(err.into());
        }
    }
    Ok(())
}

pub fn auth_login() -> Result<(), Error> {
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Err("auth login requires a console".into());
    }
    let origin = runner::connection()?.1.origin().ascii_serialization();
    let mut mode = 0;
    // SAFETY: these operations use the process's borrowed standard input handle.
    let input = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    if unsafe { GetConsoleMode(input, &mut mode) } == 0
        || unsafe { SetConsoleMode(input, mode & !ENABLE_ECHO_INPUT) } == 0
    {
        return Err(io::Error::last_os_error().into());
    }
    let mut bytes = Vec::new();
    let read = (|| -> io::Result<()> {
        use std::io::{BufRead, Write};
        write!(
            io::stderr(),
            "Save token for {origin} in Windows Credential Manager. Enter token: "
        )?;
        io::stdin()
            .lock()
            .take(2562)
            .read_until(b'\n', &mut bytes)?;
        Ok(())
    })();
    // SAFETY: restore the original mode on the same handle even if input failed.
    if unsafe { SetConsoleMode(input, mode) } == 0 {
        return Err(io::Error::last_os_error().into());
    }
    eprintln!();
    read?;
    if bytes.pop() != Some(b'\n') {
        return Err("missing or oversized console token".into());
    }
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    if bytes.is_empty() || bytes.len() > 2560 || !bytes.iter().all(u8::is_ascii_graphic) {
        return Err("invalid console token".into());
    }
    store(&origin, &mut bytes)?;
    println!("Console token saved for {origin}. Environment tokens take priority.");
    Ok(())
}

pub fn auth_logout() -> Result<(), Error> {
    let origin = runner::connection()?.1.origin().ascii_serialization();
    remove(&origin)?;
    println!("Cleared saved console credentials for {origin}. Environment tokens still apply.");
    Ok(())
}

#[test]
fn isolated_windows_credential() {
    let origin = format!("https://{}.invalid", uuid::Uuid::new_v4());
    assert!(saved(&origin).unwrap().is_none());
    store(&origin, &mut b"fixture".to_vec()).unwrap();
    let found = saved(&origin);
    remove(&origin).unwrap();
    assert_eq!(found.unwrap().as_deref(), Some("fixture"));
    assert!(saved(&origin).unwrap().is_none());
}
