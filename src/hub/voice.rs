use super::*;
use axum::extract::Multipart;
use reqwest::multipart::{Form, Part};

const SERVICES: [(&str, &str, &str); 5] = [
    (
        "openai-compatible",
        "OpenAI Compatible",
        "FUNFLEET_TRANSCRIPTION",
    ),
    ("openai", "OpenAI", "FUNFLEET_OPENAI_TRANSCRIPTION"),
    ("groq", "Groq", "FUNFLEET_GROQ_TRANSCRIPTION"),
    (
        "elevenlabs",
        "ElevenLabs",
        "FUNFLEET_ELEVENLABS_TRANSCRIPTION",
    ),
    ("deepgram", "Deepgram", "FUNFLEET_DEEPGRAM_TRANSCRIPTION"),
];

pub(super) fn configured(owner: bool) -> Vec<Value> {
    SERVICES
        .iter()
        .filter(|(_, _, prefix)| owner && model_endpoint(prefix).is_some())
        .map(|(id, label, _)| json!({"id":id,"label":label,"modes":["standard"]}))
        .collect()
}
static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

pub(super) async fn providers(Tenant(hub): Tenant, h: HeaderMap) -> Reply {
    hub.authorize(&h)?;
    let providers = configured(hub.owner);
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
            file = Some((bytes, mime, ext));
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
    let provider = fields.get("provider").ok_or(bad)?.as_str();
    let (_, _, prefix) = SERVICES
        .iter()
        .find(|(id, _, _)| *id == provider)
        .ok_or(bad)?;
    let (mut url, model, key) = model_endpoint(prefix).ok_or(bad)?;
    let (bytes, mime, ext) = file.ok_or(bad)?;
    let lang = fields
        .get("language")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    if fields.get("mode").is_some_and(|v| v != "standard") || lang.is_some_and(|s| !language(s)) {
        return Err(bad);
    }
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(120))
        .build()
        .map_err(|_| INTERNAL)?;
    let request = if provider == "deepgram" {
        url.query_pairs_mut()
            .append_pair("model", &model)
            .append_pair("smart_format", "true");
        if let Some(lang) = lang {
            url.query_pairs_mut().append_pair("language", lang);
        }
        client
            .post(url)
            .header("Authorization", format!("Token {key}"))
            .header("Content-Type", mime)
            .body(bytes)
    } else {
        let eleven = provider == "elevenlabs";
        let size = bytes.len() as u64;
        let part = Part::stream_with_length(bytes, size)
            .file_name(format!("audio.{ext}"))
            .mime_str(&mime)
            .map_err(|_| bad)?;
        let mut form = Form::new()
            .text(if eleven { "model_id" } else { "model" }, model)
            .part("file", part);
        if let Some(lang) = lang {
            let lower = lang.to_ascii_lowercase();
            let base = lower.split('-').next().unwrap_or_default();
            let (field, value) = match provider {
                "elevenlabs" => ("language_code", base),
                "groq" => ("language", base),
                "openai" => (
                    "languages[]",
                    if matches!(lower.as_str(), "zh-cn" | "zh-hk" | "zh-tw") {
                        lower.as_str()
                    } else {
                        base
                    },
                ),
                _ => ("language", lang),
            };
            form = form.text(field, value.to_owned());
        }
        let request = client.post(url).multipart(form);
        if eleven {
            request.header("xi-api-key", key)
        } else {
            request.bearer_auth(key)
        }
    };
    let mut reply = request.send().await.map_err(|_| failed)?;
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
    let text = if provider == "deepgram" {
        &result["results"]["channels"][0]["alternatives"][0]["transcript"]
    } else {
        &result["text"]
    };
    let mut response = json!({"text":text.as_str().ok_or(failed)?});
    if let Some(lang) = result["language"]
        .as_str()
        .or_else(|| result["language_code"].as_str())
        .filter(|v| language(v))
    {
        response["language"] = json!(lang);
    }
    Ok(([("cache-control", "no-store")], Json(response)))
}
