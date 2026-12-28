use super::*;
use serde_json::{Value, json};

pub struct Console {
    client: reqwest::Client,
    base: reqwest::Url,
    token: String,
}

impl Console {
    pub fn connect() -> Result<Self, Error> {
        let (client, base) = runner::connection()?;
        Ok(Self {
            client,
            base,
            token: std::env::var("FUNFLEET_TOKEN")?,
        })
    }

    pub async fn usage(&self, since: Option<&str>, until: Option<&str>) -> Result<String, Error> {
        let mut request = self
            .client
            .get(self.base.join("/api/activity")?)
            .bearer_auth(&self.token);
        for (key, value) in [("since", since), ("until", until)] {
            if let Some(input) = value {
                let ms = if let Some((n, unit)) =
                    input.split_at_checked(input.len().saturating_sub(1))
                    && let Some(multiplier) = match unit {
                        "m" => Some(60000),
                        "h" => Some(3600000),
                        "d" => Some(86400000),
                        _ => None,
                    } {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)?
                        .as_millis() as u64;
                    now.checked_sub(
                        n.parse::<u64>()?
                            .checked_mul(multiplier)
                            .ok_or("duration overflow")?,
                    )
                    .ok_or("duration out of range")?
                } else {
                    input.parse::<u64>()?
                };
                request = request.query(&[(key, ms)]);
            }
        }
        let data: Value = request.send().await?.error_for_status()?.json().await?;
        Ok(data.to_string())
    }

    async fn fleet(&self, params: &[(&str, &str)]) -> Result<Value, Error> {
        Ok(self
            .client
            .get(self.base.join("/api/v1/fleet")?)
            .bearer_auth(&self.token)
            .query(&[("compact", "true")])
            .query(params)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    }

    pub async fn list(&self, query: &str, active: bool) -> Result<String, Error> {
        let data = self
            .fleet(&[
                ("q", query),
                ("active", if active { "true" } else { "false" }),
            ])
            .await?;
        Ok(data["sessions"].to_string())
    }

    async fn lookup(&self, id: &str) -> Result<Value, Error> {
        let data = self.fleet(&[("thread", id), ("exact", id)]).await?;
        if data["sessions"][0]["thread"] != id {
            return Err("session not found".into());
        }
        Ok(json!({"session":data["sessions"][0],"messages":data["messages"]}))
    }

    pub async fn inspect(&self, id: &str) -> Result<String, Error> {
        Ok(self.lookup(id).await?.to_string())
    }

    async fn send(&self, mut body: Value) -> Result<String, Error> {
        body["id"] = json!(uuid::Uuid::new_v4().to_string());
        let result: Value = self
            .client
            .post(self.base.join("/api/v1/sessions")?)
            .bearer_auth(&self.token)
            .json(&body)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok(result.to_string())
    }

    pub async fn ping(&self, id: &str, prompt: &str, wake: bool) -> Result<String, Error> {
        let info = self.lookup(id).await?;
        let target = &info["session"];
        if !wake && target["active"] != 1 {
            return Err("inactive session, use --wake to resume".into());
        }
        self.send(json!({"thread":id,"machine":target["machine"],"workspace":target["workspace"],"agent":target["agent"],"prompt":prompt})).await
    }

    pub async fn spawn(
        &self,
        machine: &str,
        agent: Option<&str>,
        title: &str,
        parent: Option<&str>,
        prompt: &str,
    ) -> Result<String, Error> {
        let settings: Value = self
            .client
            .get(self.base.join("/api/hub-settings")?)
            .bearer_auth(&self.token)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let defaults = &settings["peerSpawnDefaults"];
        let agent = agent
            .or_else(|| defaults["agent"].as_str())
            .ok_or("no default agent")?;
        self.send(json!({"parentSessionId":parent,"model":defaults["models"][agent],"machine":machine,"agent":agent,"title":title,"prompt":prompt}))
            .await
    }
}
