use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct File {
    pub name: String,
    pub mime: String,
    pub data: String,
}

pub(super) fn valid_name(name: &str) -> bool {
    !name.trim().is_empty()
        && name.len() <= 255
        && !name.contains(['/', '\\'])
        && !name.chars().any(char::is_control)
}

impl File {
    pub fn bytes(&self) -> Option<Vec<u8>> {
        if !valid_name(&self.name) {
            return None;
        }
        let bytes = STANDARD.decode(&self.data).ok()?;
        match self.mime.as_str() {
            "image/png" if bytes.starts_with(b"\x89PNG\r\n\x1a\n") => Some(bytes),
            "image/jpeg" if bytes.starts_with(&[0xff, 0xd8, 0xff]) => Some(bytes),
            "text/plain" if !bytes.contains(&0) && std::str::from_utf8(&bytes).is_ok() => {
                Some(bytes)
            }
            _ => None,
        }
    }
}

pub(super) const MAX_TRANSFER: usize = 50 * 1024 * 1024;

pub(super) fn valid(files: &[File]) -> bool {
    valid_with_limit(files, 1048576)
}

pub(super) fn valid_with_limit(files: &[File], limit: usize) -> bool {
    files.len() <= 8
        && files.iter().map(|f| f.data.len()).sum::<usize>()
            <= 4 * (limit.div_ceil(3) + files.len())
        && files
            .iter()
            .try_fold(0usize, |size, f| {
                let bytes = f.bytes()?;
                (!bytes.is_empty()).then_some(size + bytes.len())
            })
            .is_some_and(|n| n <= limit)
}

use serde_json::{Value, json};
use std::{
    fs,
    io::{self, Write},
    path::PathBuf,
};

pub(super) struct ImagePath(pub PathBuf);

impl Drop for ImagePath {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

impl File {
    pub fn image(&self) -> Value {
        json!({"type":"image","mimeType":self.mime,"data":self.data})
    }

    pub fn temporary_image(&self) -> io::Result<ImagePath> {
        let ext = if self.mime == "image/png" {
            "png"
        } else {
            "jpg"
        };
        let path = std::env::temp_dir().join(format!("funfleet-{}.{ext}", uuid::Uuid::new_v4()));
        let mut opts = fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&path)?;
        let guard = ImagePath(path);
        let bytes = self
            .bytes()
            .ok_or_else(|| io::Error::other("invalid image"))?;
        let result = file.write_all(&bytes);
        drop(file);
        result?;
        Ok(guard)
    }
}

pub(super) fn prepare(task: &mut super::Task) -> io::Result<Vec<ImagePath>> {
    if !valid_with_limit(&task.files, MAX_TRANSFER) {
        return Err(io::Error::other("invalid attachments"));
    }
    if task.prompt.trim().is_empty() {
        task.prompt = "Review the attached files.".into();
    }
    let mut paths = vec![];
    for file in std::mem::take(&mut task.files) {
        if file.mime == "text/plain" {
            let text = String::from_utf8(
                file.bytes()
                    .ok_or_else(|| io::Error::other("invalid text attachment"))?,
            )
            .map_err(io::Error::other)?;
            task.prompt
                .push_str(&format!("\n\n{}\n{}", file.name, text));
        } else if task.agent == super::Agent::Codex {
            paths.push(file.temporary_image()?);
        } else {
            task.files.push(file);
        }
    }
    Ok(paths)
}

pub(super) fn inline_png(data: &str) -> Option<String> {
    if data.len() > 180_000 {
        return None;
    }
    let bytes = STANDARD.decode(data).ok()?;
    if !bytes.starts_with(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR") || bytes.len() < 33 {
        return None;
    }
    for chunk in bytes[16..24].chunks_exact(4) {
        if !(1..=2048).contains(&u32::from_be_bytes(chunk.try_into().ok()?)) {
            return None;
        }
    }
    Some(format!(
        "\n\n![Agent 图片](data:image/png;base64,{data})\n\n"
    ))
}
