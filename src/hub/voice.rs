use super::*;
use axum::extract::Multipart;
use reqwest::multipart::{Form, Part};

const PROVIDER: &str = "openai-compatible";
const CONFIG: &str = "FUNFLEET_TRANSCRIPTION";
static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

pub(super) async fn providers(Tenant(hub): Tenant, h: HeaderMap) -> Reply {
    hub.authorize(&h)?;
    let providers = if hub.owner && model_endpoint(CONFIG).is_some() {
        json!([{"id":PROVIDER,"label":"OpenAI Compatible","modes":["standard"]}])
    } else {
        json!([])
    };
    Ok(Json(json!({"providers":providers})))
}

fn language(value: &str) -> bool {
    let mut parts = value.split('-');
    let first = parts.next().unwrap_or_default();
    value.len() <= 35
        && (2..=3).contains(&first.len())
        && first.bytes().all(|b| b.is_ascii_alphabetic())
        && parts.all(|part| {
            (2..=8).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_alphanumeric())
        })
}

pub(super) async fn transcribe(
    Tenant(hub): Tenant,
    h: HeaderMap,
    mut input: Multipart,
) -> Result<impl axum::response::IntoResponse, StatusCode> {
    hub.authorize(&h)?;
    if !hub.owner {
        return Err(StatusCode::FORBIDDEN);
    }
    let bad = StatusCode::BAD_REQUEST;
    let failed = StatusCode::BAD_GATEWAY;
    let (url, model, key) = model_endpoint(CONFIG).ok_or(bad)?;
    let _slot = SLOTS
        .try_acquire()
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    let mut file = None;
    let mut fields = HashMap::new();
    while let Some(field) = input.next_field().await.map_err(|e| e.status())? {
        let name = field.name().ok_or(bad)?.to_owned();
        if name == "file" {
            if file.is_some() || field.file_name().is_none() {
                return Err(bad);
            }
            let mime = field
                .content_type()
                .ok_or(bad)?
                .split(';')
                .next()
                .ok_or(bad)?;
            let ext = match mime {
                "audio/webm" | "video/webm" => "webm",
                "audio/mp4" | "video/mp4" | "audio/x-m4a" => "m4a",
                "audio/mpeg" | "audio/mp3" => "mp3",
                "audio/wav" | "audio/x-wav" => "wav",
                "audio/ogg" => "ogg",
                "audio/flac" => "flac",
                _ => return Err(bad),
            };
            let mime = mime.to_owned();
            let bytes = field.bytes().await.map_err(|e| e.status())?;
            if bytes.is_empty() || bytes.len() > 25 * 1024 * 1024 {
                return Err(bad);
            }
            file = Some(
                Part::stream_with_length(bytes.clone(), bytes.len() as u64)
                    .file_name(format!("audio.{ext}"))
                    .mime_str(&mime)
                    .map_err(|_| bad)?,
            );
        } else {
            if !matches!(name.as_str(), "mode" | "provider" | "language")
                || fields.contains_key(&name)
                || field.file_name().is_some()
            {
                return Err(bad);
            }
            let value = field.bytes().await.map_err(|e| e.status())?;
            if value.len() > 64 {
                return Err(bad);
            }
            fields.insert(
                name,
                std::str::from_utf8(&value).map_err(|_| bad)?.to_owned(),
            );
        }
    }
    if fields.get("provider").map(String::as_str) != Some(PROVIDER)
        || fields.get("mode").is_some_and(|v| v != "standard")
    {
        return Err(bad);
    }
    let mut form = Form::new()
        .text("model", model)
        .part("file", file.ok_or(bad)?);
    if let Some(lang) = fields
        .get("language")
        .map(|v| v.trim())
        .filter(|s| !s.is_empty())
    {
        if !language(lang) {
            return Err(bad);
        }
        form = form.text("language", lang.to_owned());
    }
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(120))
        .build()
        .map_err(|_| INTERNAL)?;
    let mut reply = client
        .post(url)
        .bearer_auth(key)
        .multipart(form)
        .send()
        .await
        .map_err(|_| failed)?;
    if !reply.status().is_success() {
        return Err(failed);
    }
    let mut body = Vec::new();
    while let Some(chunk) = reply.chunk().await.map_err(|_| failed)? {
        if body.len() + chunk.len() > 65536 {
            return Err(failed);
        }
        body.extend_from_slice(&chunk);
    }
    let result: Value = serde_json::from_slice(&body).map_err(|_| failed)?;
    let mut response = json!({"text":result["text"].as_str().ok_or(failed)?});
    if let Some(lang) = result["language"].as_str().filter(|v| language(v)) {
        response["language"] = json!(lang);
    }
    Ok(([("cache-control", "no-store")], Json(response)))
}
