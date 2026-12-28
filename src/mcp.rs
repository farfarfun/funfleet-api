use super::{Error, runner};
use serde_json::{Value, json};
use std::io::{self, BufRead, Read, Write};

fn tools(writes: bool) -> Value {
    let mut tools = Vec::new();
    for (name, description, field) in [
        (
            "list_peers",
            "List sessions in this group",
            "includeInactive",
        ),
        (
            "search_peers",
            "Search group sessions by title or ID",
            "query",
        ),
        (
            "inspect_peer",
            "Read recent messages from a group session",
            "sessionId",
        ),
        ("change_title", "Rename this session", "title"),
    ] {
        let optional = field == "includeInactive";
        let mut properties = json!({(field):{"type":if optional {"boolean"} else {"string"}}});
        if name != "change_title" {
            properties["limit"] = json!({"type":"integer","minimum":1,"maximum":100,"default":30});
        }
        tools.push(json!({"name":name,"description":description,"annotations":{"readOnlyHint":name!="change_title","destructiveHint":name=="change_title","openWorldHint":false},"inputSchema":{
            "type":"object","properties":properties,
            "required":if optional {vec![]} else {vec![field]}, "additionalProperties":false
        }}));
    }
    tools.push(json!({"name":"session_job","description":"List, update or clear job meters for this session only. Does not launch or stop commands.",
      "inputSchema":{"type":"object","required":["action"],"additionalProperties":false,"properties":{
        "action":{"type":"string","enum":["list","update","clear"]},"jobKey":{"type":"string"},"expectedRunId":{"type":"string"},
        "unit":{"type":"string"},"detail":{"type":"string"},"done":{"type":"number"},"total":{"type":"number"},"remaining":{"type":"number"},
        "status":{"type":"string","enum":["running","failed","completed"]}
      }}}));
    if writes {
        for (name, description, properties, required) in [
            (
                "ping_peer",
                "Queue a message for a different same-group peer. Set wake only with user consent.",
                json!({"sessionId":{"type":"string"},"wake":{"type":"boolean"},"deliveryMode":{"type":"string","enum":["auto","queue","steer"]}}),
                vec!["message", "sessionId"],
            ),
            (
                "spawn_peer",
                "Create a group member on this machine using the same agent and workspace.",
                json!({"name":{"type":"string"}}),
                vec!["message"],
            ),
        ] {
            let mut fields = properties;
            fields["replyVia"] = json!({"type":"string","enum":["hub"],"description":"Ask the Hub to queue the reply in this session when the peer finishes."});
            fields["message"] = json!({"type":"string"});
            tools.push(json!({"name":name,"description":description,"inputSchema":{"type":"object","required":required,"properties":fields,"additionalProperties":false}}));
        }
    }
    json!({"tools":tools})
}

pub async fn mcp() -> Result<(), Error> {
    let token = std::env::var("FUNFLEET_PEER_TOKEN")?;
    let (client, base) = runner::connection()?;
    let url = base.join("/api/v1/peer")?;
    let mut input = io::stdin().lock();
    let mut line = Vec::new();
    loop {
        line.clear();
        let size = input.by_ref().take(65537).read_until(b'\n', &mut line)?;
        if size == 0 {
            return Ok(());
        }
        if size > 65536 {
            return Err("oversized MCP frame".into());
        }
        let Ok(req) = serde_json::from_slice::<Value>(&line) else {
            println!(
                r#"{{"jsonrpc":"2.0","id":null,"error":{{"code":-32700,"message":"Parse error"}}}}"#
            );
            continue;
        };
        let mut reply = json!({"jsonrpc":"2.0","id":req["id"]});
        let params = &req["params"];
        if req["jsonrpc"] != "2.0" || !req["method"].is_string() {
            reply["error"] = json!({"code":-32600,"message":"Invalid request"});
        } else if req.get("id").is_none() {
            continue;
        } else {
            match req["method"].as_str() {
                Some("initialize") => {
                    let version = match params["protocolVersion"].as_str() {
                        Some(v @ ("2024-11-05" | "2025-03-26" | "2025-06-18")) => v,
                        _ => "2025-11-25",
                    };
                    reply["result"] = json!({"protocolVersion":version,"capabilities":{"tools":{}},
                        "serverInfo":{"name":"funfleet","version":env!("CARGO_PKG_VERSION")}});
                }
                Some("ping") => reply["result"] = json!({}),
                Some("tools/list") => reply["result"] = tools(token.starts_with("delegate/")),
                Some("tools/call") => {
                    let response = client
                        .post(url.clone())
                        .bearer_auth(&token)
                        .json(params)
                        .send()
                        .await;
                    let result = match response {
                        Ok(r) if r.status().is_success() => r.json::<Value>().await.ok(),
                        _ => None,
                    };
                    reply["result"] = json!({"isError":result.is_none(),"content":[{"type":"text",
                        "text":result.map(|v|v.to_string()).unwrap_or_else(||"Peer request denied or unavailable".into())}]});
                }
                _ => reply["error"] = json!({"code":-32601,"message":"Method not found"}),
            }
        }
        println!("{reply}");
        io::stdout().flush()?;
    }
}
