use super::Error;

#[cfg(windows)]
pub(super) fn process(pid: u32) -> Result<impl Fn() -> Result<bool, Error>, Error> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::{
        Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT},
        System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject},
    };
    // Only request wait access. A handle stays bound to the original process across PID reuse.
    let raw = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
    if raw.is_null() {
        return Err(std::io::Error::last_os_error().into());
    }
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    Ok(
        move || match unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) } {
            WAIT_TIMEOUT => Ok(true),
            WAIT_OBJECT_0 => Ok(false),
            _ => Err(std::io::Error::last_os_error().into()),
        },
    )
}

#[cfg(target_os = "macos")]
pub(super) fn process(pid: u32) -> Result<impl Fn() -> Result<bool, Error>, Error> {
    let pid = i32::try_from(pid)?;
    let identity = move || -> Result<Option<(u64, u64)>, Error> {
        let mut data = std::mem::MaybeUninit::<libc::proc_bsdinfo>::uninit();
        let size = std::mem::size_of_val(&data) as i32;
        // Read only a complete kernel result into a correctly sized BSD info struct.
        let n = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                data.as_mut_ptr().cast(),
                size,
            )
        };
        if n != size {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ESRCH) {
                return Ok(None);
            }
            return Err(error.into());
        }
        let info = unsafe { data.assume_init() };
        Ok((info.pbi_status != libc::SZOMB)
            .then_some((info.pbi_start_tvsec, info.pbi_start_tvusec)))
    };
    let start = identity()?.ok_or("target process is not running")?;
    Ok(move || Ok(identity()? == Some(start)))
}

#[cfg(target_os = "linux")]
pub(super) fn process(pid: u32) -> Result<impl Fn() -> Result<bool, Error>, Error> {
    // Field 22 is the kernel start tick. The command name can contain spaces and ')'.
    let identity = move || -> Result<Option<String>, Error> {
        let stat = match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            value => value?,
        };
        let mut fields = stat
            .rsplit_once(')')
            .ok_or("invalid process stat")?
            .1
            .split_whitespace();
        if matches!(fields.next(), Some("Z" | "X")) {
            return Ok(None);
        }
        Ok(Some(
            fields
                .nth(18)
                .ok_or("missing process start time")?
                .to_owned(),
        ))
    };
    let start = identity()?.ok_or("target process is not running")?;
    Ok(move || Ok(identity()?.as_ref() == Some(&start)))
}
