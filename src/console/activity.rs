use super::*;

fn timestamp(input: &str, now: i64) -> Result<i64, Error> {
    let input = input.trim();
    if input.ends_with(['m', 'h', 'd'])
        && input[..input.len() - 1].bytes().all(|b| b.is_ascii_digit())
    {
        return now
            .checked_sub(deadline(input, 0)?)
            .ok_or_else(|| "duration overflow".into());
    }
    if input.len() == 10 && input.contains('-') {
        return deadline(&format!("{input}T00:00:00Z"), 0);
    }
    if input.contains(['T', 't']) || input.bytes().all(|b| b.is_ascii_digit()) {
        return deadline(input, 0);
    }
    Err("expected 30m, 24h, 7d, ISO date or epoch milliseconds".into())
}

fn worked(session: &Value, since: i64, until: i64) -> Result<i64, Error> {
    let mut events = Vec::new();
    for (key, turn, wait) in [("turns", 1, 0), ("waits", 0, 1)] {
        for span in session[key]
            .as_array()
            .ok_or("invalid activity intervals")?
        {
            let start = span["start"].as_i64().ok_or("missing start")?.max(since);
            let end = span["end"].as_i64().unwrap_or(until).min(until);
            if start < end {
                events.push((start, turn, wait));
                events.push((end, -turn, -wait));
            }
        }
    }
    events.sort_unstable();
    let (mut last, mut turns, mut waits, mut total) = (since, 0, 0, 0);
    for (at, turn, wait) in events {
        if turns > 0 && waits == 0 {
            total += at - last;
        }
        last = at;
        turns += turn;
        waits += wait;
    }
    Ok(total)
}

fn duration(ms: i64) -> String {
    let minutes = (ms + 30000) / 60000;
    match (minutes / 60, minutes % 60) {
        (0, m) => format!("{m}m"),
        (h, 0) => format!("{h}h"),
        (h, m) => format!("{h}h {m}m"),
    }
}

fn report(data: &Value) -> Result<String, Error> {
    let sessions = data["sessions"].as_array().ok_or("missing sessions")?;
    if sessions.is_empty() {
        return Ok("No agent activity in this period.".into());
    }
    let since = data["since"].as_i64().ok_or("missing since")?;
    let until = data["until"]
        .as_i64()
        .ok_or("missing until")?
        .min(data["generatedAt"].as_i64().ok_or("missing generatedAt")?);
    let mut rows = Vec::new();
    let mut total = 0;
    for session in sessions {
        let ms = worked(session, since, until)?;
        total += ms;
        let turns = session["turns"].as_array().ok_or("missing turns")?;
        let live = if turns.iter().any(|t| t["end"].is_null()) {
            " (working now)"
        } else {
            ""
        };
        let clean = |field: &str, default: &str| {
            session[field]
                .as_str()
                .unwrap_or(default)
                .replace(char::is_control, " ")
        };
        rows.push((
            ms,
            format!(
                "  {:>7}  {} · {} · {} · {} turn{}{live}",
                duration(ms),
                clean("title", "untitled"),
                clean("flavor", "agent"),
                clean("machineName", "unknown machine"),
                turns.len(),
                if turns.len() == 1 { "" } else { "s" }
            ),
        ));
    }
    rows.sort_by_key(|row| std::cmp::Reverse(row.0));
    let mut lines = vec![format!(
        "Agents worked {} across {} session{}:",
        duration(total),
        rows.len(),
        if rows.len() == 1 { "" } else { "s" }
    )];
    lines.extend(rows.into_iter().map(|(_, line)| line));
    Ok(lines.join("\n"))
}

#[test]
fn overlapping_turns_and_waits() {
    let session = json!({"turns":[{"start":0,"end":6},{"start":4,"end":null}],"waits":[{"start":3,"end":5},{"start":4,"end":7}]});
    assert_eq!(worked(&session, 1, 10).unwrap(), 5);
}

impl Console {
    pub fn activity_window(since: Option<&str>, until: Option<&str>) -> Result<(i64, i64), Error> {
        let now = now_ms();
        let until = until.map(|s| timestamp(s, now)).transpose()?.unwrap_or(now);
        let since = since
            .map(|s| timestamp(s, now))
            .transpose()?
            .unwrap_or(until.saturating_sub(86400000));
        if since < 0 || since >= until || until - since > 31 * 86400000 {
            return Err("expected since < until within 31 days".into());
        }
        Ok((since, until))
    }

    pub async fn usage(&self, since: Option<&str>, until: Option<&str>) -> Result<String, Error> {
        self.activity(Self::activity_window(since, until)?, true)
            .await
            .map_err(|(_, error)| error)
    }

    pub async fn activity(
        &self,
        (since, until): (i64, i64),
        json: bool,
    ) -> Result<String, (i32, Error)> {
        let response = self
            .client
            .get(
                self.base
                    .join("/api/activity")
                    .map_err(|e| (1, Error::from(e)))?,
            )
            .bearer_auth(&self.token)
            .query(&[("since", since), ("until", until)])
            .send()
            .await
            .map_err(|e| (1, Error::from(e)))?;
        match response.status().as_u16() {
            401 | 403 => return Err((3, "hub refused activity request".into())),
            404 => return Err((4, "hub does not support activity reports".into())),
            200 => {}
            _ => return Err((1, "activity request failed".into())),
        }
        let mut data: Value = response.json().await.map_err(|e| (1, Error::from(e)))?;
        if !data["sessions"].is_array() {
            return Err((1, "missing sessions".into()));
        }
        data["schema"] = json!("hapi.activity.v1");
        data["hubUrl"] = json!(self.base.origin().ascii_serialization());
        data["localMachineId"] = Value::Null;
        data["generatedAt"] = json!(now_ms());
        data["since"] = json!(since);
        data["until"] = json!(until);
        if json {
            Ok(data.to_string())
        } else {
            report(&data).map_err(|e| (1, e))
        }
    }
}
