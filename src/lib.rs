mod attachments;
mod codex;
#[cfg(unix)]
mod desktop;
#[cfg(unix)]
pub use desktop::{attach_desktop, desktop_threads, detach_desktop};
mod console;
mod project;
pub use console::{Console, InactivePeer, SpawnOptions};
mod acp;
mod history;
mod hub;
#[cfg(target_os = "linux")]
mod isolation;
#[cfg(target_os = "linux")]
mod write_runner;
pub use history::{import, import_options, import_workspace};
#[cfg(target_os = "linux")]
pub use write_runner::team_runner;
#[cfg(unix)]
mod local_auth;
#[cfg(windows)]
#[path = "windows_auth.rs"]
mod local_auth;
#[cfg(any(unix, windows))]
pub use local_auth::{auth_login, auth_logout};
mod mcp;
pub use mcp::mcp;
mod pi;
mod relay;
mod runner;
mod screen;
mod tools;
mod worktree;
pub use hub::{github_pr, hub, hub_with_relay};
pub use runner::{auth_status, doctor, managed_runner, runner, runner_control, runner_with_roots};
use serde::{Deserialize, Serialize};

type Error = Box<dyn std::error::Error>;
#[derive(Serialize, Deserialize, Debug, PartialEq, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum Agent {
    Codex,
    Claude,
    Pi,
    Cursor,
    Grok,
    Copilot,
    Kimi,
    Opencode,
    Dsh,
    Antigravity,
}

fn codex_only() -> bool {
    std::env::var("FUNFLEET_CODEX_ONLY").as_deref() == Ok("1")
}

impl Agent {
    fn supports_quotas(&self) -> bool {
        matches!(
            self,
            Self::Codex | Self::Claude | Self::Antigravity | Self::Kimi
        )
    }

    fn binary(self) -> &'static str {
        match self {
            Self::Cursor => "agent",
            Self::Antigravity => "agy",
            _ => self.name(),
        }
    }
    fn acp(self) -> Option<&'static [&'static str]> {
        match self {
            Self::Codex | Self::Claude | Self::Pi => None,
            Self::Grok => Some(&["agent", "stdio"]),
            Self::Copilot => Some(&["--acp", "--stdio"]),
            Self::Dsh => Some(&["--profile", "acp"]),
            _ => Some(&["acp"]),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::Claude => "claude",
            Self::Pi => "pi",
            Self::Cursor => "cursor",
            Self::Grok => "grok",
            Self::Copilot => "copilot",
            Self::Kimi => "kimi",
            Self::Opencode => "opencode",
            Self::Dsh => "dsh",
            Self::Antigravity => "antigravity",
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ClaudeMode {
    Default,
    Plan,
}

#[derive(Serialize, Deserialize)]
struct Task {
    opencode_mode: Option<String>,
    claude_mode: Option<ClaudeMode>,
    #[serde(default)]
    copilot_plan: Option<bool>,
    #[serde(default)]
    standard_tier: bool,
    #[serde(default)]
    codex_fork: bool,
    #[serde(default)]
    summary_contract: bool,
    #[serde(default)]
    plan: bool,
    peer_token: Option<String>,
    worktree: Option<String>,
    #[serde(default)]
    reuse_worktree: bool,
    #[serde(default)]
    fast: bool,
    workspace: String,
    #[serde(default)]
    files: Vec<attachments::File>,
    model: Option<String>,
    effort: Option<String>,
    resume: Option<String>,
    id: String,
    agent: Agent,
    prompt: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[derive(Default)]
struct Usage {
    generation_ms: Option<u32>,
    turns: Option<u32>,
    context_window: Option<u64>,
    context_used: Option<u64>,
    input_tokens: u32,
    output_tokens: u32,
    cache_read_tokens: u32,
    cache_creation_tokens: u32,
}

#[derive(Serialize, Deserialize)]
struct Report {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    codex_turn: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    resolved_questions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    questions: Vec<Ask>,
    usage: Option<Usage>,
    resume: Option<String>,
    id: String,
    success: bool,
    output: String,
}

#[derive(Serialize, Deserialize)]
struct Poll {
    #[serde(default)]
    write_isolation: bool,
    supervised_instance: Option<String>,
    #[serde(default)]
    pinned_fork: bool,
    #[serde(default)]
    opencode_modes: bool,
    #[serde(default)]
    claude_modes: bool,
    #[serde(default)]
    copilot_modes: bool,
    #[serde(default)]
    codex_tiers: bool,
    #[serde(default)]
    project_paths: bool,
    #[serde(default)]
    pi_models: bool,
    #[serde(default)]
    claude_models: bool,
    #[serde(default)]
    opencode_models: bool,
    #[serde(default)]
    kimi_models: bool,
    #[serde(default)]
    agy_models: bool,
    #[serde(default)]
    dsh_models: bool,
    #[serde(default)]
    grok_models: bool,
    #[serde(default)]
    copilot_models: bool,
    #[serde(default)]
    codex_fork: bool,
    platform: Option<String>,
    version: Option<String>,
    #[serde(default)]
    quotas: bool,
    #[serde(default)]
    kimi_quota: bool,
    #[serde(default)]
    codex_plan: bool,
    #[serde(default)]
    peers: bool,
    #[serde(default)]
    worktrees: bool,
    codex_models: Option<Vec<String>>,
    catalog: Option<Vec<codex::Model>>,
    steer_ack: Option<SteerAck>,
    #[serde(default)]
    tools: Vec<tools::Tool>,
    workspaces: Option<Vec<String>>,
    parallel: Option<u8>,
    #[serde(default)]
    project: bool,
    result: Option<project::ResultData>,
    progress: Option<Progress>,
    agents: Vec<Agent>,
    busy: bool,
    report: Option<Report>,
}

impl Poll {
    fn restrict_to_codex(&mut self) {
        // A mixed legacy Runner queries all providers in a single quota request.
        self.quotas &= self.agents == [Agent::Codex];
        self.agents.retain(|agent| *agent == Agent::Codex);
        self.kimi_quota = false;
        self.opencode_modes = false;
        self.claude_modes = false;
        self.copilot_modes = false;
        self.pi_models = false;
        self.claude_models = false;
        self.opencode_models = false;
        self.kimi_models = false;
        self.agy_models = false;
        self.dsh_models = false;
        self.grok_models = false;
        self.copilot_models = false;
    }
}

#[derive(Serialize, Deserialize)]
struct Progress {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    effort_options: Option<acp::EffortOptions>,
    #[serde(default)]
    steerable: bool,
    ask: Option<Ask>,
    id: String,
    output: String,
}

#[derive(Serialize, Deserialize, Clone)]
struct Ask {
    #[serde(default)]
    question: bool,
    key: String,
    details: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct Steer {
    id: String,
    text: String,
}
#[derive(Clone, Serialize, Deserialize)]
struct SteerAck {
    id: String,
    accepted: bool,
}
