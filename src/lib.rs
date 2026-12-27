mod hub;
mod runner;
pub use hub::hub;
pub use runner::runner;
use serde::{Deserialize, Serialize};

type Error = Box<dyn std::error::Error>;
#[derive(Serialize, Deserialize, Debug, PartialEq, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum Agent {
    Codex,
    Claude,
}

impl Agent {
    fn name(self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::Claude => "claude",
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Task {
    id: String,
    agent: Agent,
    prompt: String,
}

#[derive(Serialize, Deserialize)]
struct Report {
    id: String,
    success: bool,
    output: String,
}

#[derive(Serialize, Deserialize)]
struct Poll {
    agents: Vec<Agent>,
    busy: bool,
    report: Option<Report>,
}
