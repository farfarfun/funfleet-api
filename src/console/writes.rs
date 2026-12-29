use super::*;

const WRITES: &str = "/api/v2/writes";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Review {
    id: String,
    generation: i64,
    scope: hub::writes::Scope,
    state: String,
    #[serde(rename = "expires")]
    _expires: i64,
    #[serde(rename = "dirty")]
    _dirty: bool,
    #[serde(rename = "decision")]
    _decision: (),
}

fn check_id(id: &str) -> Result<(), Error> {
    if !history::local_id(Agent::Codex, id) {
        return Err("expected a full lowercase UUID".into());
    }
    Ok(())
}

impl Console {
    async fn write_call(&self, request: reqwest::RequestBuilder) -> Result<Value, Error> {
        if self.peer {
            return Err("writes require owner credentials".into());
        }
        let response = request
            .bearer_auth(&self.token)
            .send()
            .await?
            .error_for_status()?;
        if response.status() != reqwest::StatusCode::OK {
            return Err("unexpected write response".into());
        }
        Ok(response.json().await?)
    }

    pub async fn request_write(
        &self,
        thread: &str,
        path: &str,
        model: &str,
        prompt: &str,
        id: Option<&str>,
    ) -> Result<String, Error> {
        check_id(thread)?;
        let id = match id {
            Some(id) => {
                check_id(id)?;
                id.to_owned()
            }
            None => uuid::Uuid::new_v4().to_string(),
        };
        let prepare = self
            .client
            .post(self.base.join(&format!("{WRITES}/prepare"))?)
            .json(&json!({"thread":thread,"path":path,"model":model,"prompt":prompt}));
        let prepared = self.write_call(prepare).await?;
        let dirty = prepared["dirty"]
            .as_bool()
            .ok_or("missing baseline status")?;
        let request = self
            .client
            .post(self.base.join(WRITES)?)
            .json(&json!({"id":id,"scope":prepared["scope"]}));
        let mut task = self.write_call(request).await?;
        if task["id"] != id || task["scope"] != prepared["scope"] {
            return Err("write request did not match the prepared scope".into());
        }
        // The stored dirty flag is only available after the Runner starts.
        if task["state"] == "requested" {
            task["dirty"] = json!(dirty);
        }
        Ok(task.to_string())
    }

    pub async fn approve_write(&self, id: &str, reviewed: &str) -> Result<String, Error> {
        check_id(id)?;
        let task: Review =
            serde_json::from_str(reviewed).map_err(|_| "expected the reviewed request JSON")?;
        if task.id != id || task.generation <= 0 || task.state != "requested" {
            return Err("expected the matching requested task".into());
        }
        let request = self
            .client
            .post(self.base.join(&format!("{WRITES}/{id}/approve"))?)
            .json(&json!({"generation":task.generation,"scope":task.scope}));
        Ok(self.write_call(request).await?.to_string())
    }

    pub async fn inspect_write(&self, action: &str, id: &str) -> Result<String, Error> {
        check_id(id)?;
        let request = match action {
            "list" => self
                .client
                .get(self.base.join(WRITES)?)
                .query(&[("thread", id)]),
            "get" => self.client.get(self.base.join(&format!("{WRITES}/{id}"))?),
            "diff" => self
                .client
                .get(self.base.join(&format!("{WRITES}/{id}/diff"))?),
            _ => return Err("unknown write query".into()),
        };
        Ok(self.write_call(request).await?.to_string())
    }

    pub async fn change_write(
        &self,
        action: &str,
        id: &str,
        generation: i64,
    ) -> Result<String, Error> {
        check_id(id)?;
        if generation <= 0 {
            return Err("expected a positive write generation".into());
        }
        let (route, body) = match action {
            "stop" => ("stop", json!({"generation":generation})),
            "keep" | "discard" => ("resolve", json!({"generation":generation,"action":action})),
            _ => return Err("unknown write decision".into()),
        };
        let request = self
            .client
            .post(self.base.join(&format!("{WRITES}/{id}/{route}"))?)
            .json(&body);
        Ok(self.write_call(request).await?.to_string())
    }
}
