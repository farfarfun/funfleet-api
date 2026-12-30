//! Open one console namespace and migrate its SQLite data before serving requests.
use super::*;

pub(super) fn open(path: &str, name: &str, namespace: Namespace) -> Result<Arc<Hub>, Error> {
    let Namespace {
        token,
        runners: config,
    } = namespace;
    let mut runners = HashMap::new();
    if token.len() < 32 || config.is_empty() {
        return Err("provide console and runner tokens of at least 32 characters".into());
    }
    for (name, key) in config {
        if key.len() < 32
            || key == token
            || name.trim().is_empty()
            || runners.insert(key, name).is_some()
        {
            return Err("invalid or duplicate runner credential".into());
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // New databases may hold private chat and device registration secrets.
        std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(path)?;
    }
    let db = Connection::open(path)?;
    db.execute_batch("CREATE TEMP TABLE terminal_control(thread TEXT PRIMARY KEY,ticket TEXT NOT NULL,expires INTEGER NOT NULL);
        CREATE TEMP TABLE telegram_reviews(chat INTEGER PRIMARY KEY,nonce TEXT NOT NULL,task TEXT NOT NULL,key TEXT NOT NULL,expires INTEGER NOT NULL);
        CREATE TEMP TABLE approvals(task TEXT PRIMARY KEY,key TEXT NOT NULL,details TEXT NOT NULL,allow INTEGER,question INTEGER NOT NULL,answer TEXT);
        CREATE TEMP TRIGGER revoke_terminal_reviews AFTER INSERT ON terminal_control BEGIN
            DELETE FROM telegram_reviews WHERE task IN (SELECT id FROM sessions WHERE thread=NEW.thread);
        END;
        CREATE TEMP TRIGGER clear_review AFTER DELETE ON approvals BEGIN DELETE FROM telegram_reviews WHERE task=OLD.task; END;
        CREATE TEMP TRIGGER replace_review AFTER UPDATE ON approvals BEGIN DELETE FROM telegram_reviews WHERE task=OLD.task; END;
        CREATE TEMP TABLE agent_catalog(machine TEXT,agent TEXT,models TEXT NOT NULL,fetched INTEGER NOT NULL,PRIMARY KEY(machine,agent));
        CREATE TEMP TABLE quota_cache(machine TEXT PRIMARY KEY,data TEXT NOT NULL,expires INTEGER NOT NULL);
        CREATE TEMP TABLE machines(name TEXT PRIMARY KEY, agents TEXT, seen INTEGER,project INTEGER,workspaces TEXT,codex_models TEXT,worktrees INTEGER,codex_plan INTEGER,quotas INTEGER,platform TEXT,version TEXT,first_seen INTEGER,catalog TEXT,opencode_modes INTEGER,fork_snapshot INTEGER,claude_modes INTEGER,codex_tiers INTEGER,project_paths INTEGER,codex_fork INTEGER,pi_models INTEGER,claude_models INTEGER,opencode_models INTEGER,kimi_models INTEGER,grok_models INTEGER,supervised_instance TEXT,copilot_modes INTEGER,dsh_models INTEGER,copilot_models INTEGER,agy_models INTEGER,kimi_quota INTEGER,write_isolation INTEGER);
        CREATE TEMP TABLE live_efforts(task TEXT PRIMARY KEY,body TEXT NOT NULL);
        CREATE TEMP TABLE title_requests(thread TEXT,started INTEGER,active INTEGER);
        CREATE TEMP TABLE runner_restarts(machine TEXT PRIMARY KEY,instance TEXT NOT NULL,expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS disabled_kimi_quota(machine TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS machine_labels(machine TEXT PRIMARY KEY,label TEXT,version INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY,machine TEXT,agent TEXT,prompt TEXT,
        state TEXT DEFAULT 'queued', created INTEGER DEFAULT(unixepoch()), started INTEGER,output TEXT DEFAULT '');")?;
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 0 {
        db.execute_batch(
            "BEGIN IMMEDIATE;
          ALTER TABLE sessions ADD COLUMN thread TEXT;
          ALTER TABLE sessions ADD COLUMN native TEXT;
          ALTER TABLE sessions ADD COLUMN title TEXT;
          ALTER TABLE sessions ADD COLUMN archived INTEGER NOT NULL DEFAULT 0;
          ALTER TABLE sessions ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0;
          ALTER TABLE sessions ADD COLUMN scheduled INTEGER;
          UPDATE sessions SET thread=id;
          CREATE INDEX sessions_thread ON sessions(thread);
          CREATE INDEX sessions_state ON sessions(state,machine);
          PRAGMA user_version=1;
          COMMIT;",
        )?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 1 {
        db.execute_batch(
            "BEGIN IMMEDIATE;
          ALTER TABLE sessions ADD COLUMN unread INTEGER NOT NULL DEFAULT 0;
          ALTER TABLE sessions ADD COLUMN model TEXT;
          ALTER TABLE sessions ADD COLUMN effort TEXT;
          PRAGMA user_version=2;
          COMMIT;",
        )?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 2 {
        db.execute_batch("BEGIN IMMEDIATE;
        ALTER TABLE sessions ADD COLUMN ended INTEGER;
        CREATE TABLE waits(task TEXT,key TEXT,start INTEGER,finish INTEGER,tool TEXT,PRIMARY KEY(task,key));
        CREATE TRIGGER task_ended AFTER UPDATE OF state ON sessions
        WHEN OLD.state='running' AND NEW.state!='running' BEGIN
            UPDATE sessions SET ended=unixepoch() WHERE id=NEW.id;
            UPDATE waits SET finish=unixepoch()*1000 WHERE task=NEW.id AND finish IS NULL;
        END;
        CREATE TRIGGER task_removed AFTER DELETE ON sessions BEGIN
            DELETE FROM waits WHERE task=OLD.id;
        END;
        PRAGMA user_version=3;
        COMMIT;")?;
    }
    db.execute_batch("UPDATE waits SET finish=unixepoch()*1000 WHERE finish IS NULL;")?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS scratch(thread TEXT REFERENCES sessions(id) ON DELETE CASCADE,id TEXT,body TEXT,created INTEGER,updated INTEGER,PRIMARY KEY(thread,id));
        PRAGMA foreign_keys=ON;")?;
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 3 {
        db.execute_batch(
            "BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN priority INTEGER NOT NULL DEFAULT 0;
          PRAGMA user_version=4; COMMIT;",
        )?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 4 {
        db.execute_batch(
            "BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN files TEXT NOT NULL DEFAULT '[]';
          PRAGMA user_version=5; COMMIT;",
        )?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 5 {
        db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN workspace TEXT NOT NULL DEFAULT 'default';
          PRAGMA user_version=6; COMMIT;")?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 6 {
        db.execute_batch(
            "BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN usage TEXT;
          PRAGMA user_version=7; COMMIT;",
        )?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 7 {
        db.execute_batch("BEGIN IMMEDIATE;
          ALTER TABLE sessions ADD COLUMN head INTEGER NOT NULL DEFAULT 0;
          ALTER TABLE sessions ADD COLUMN revision INTEGER NOT NULL DEFAULT 0;
          ALTER TABLE sessions ADD COLUMN read_rev INTEGER NOT NULL DEFAULT 0;
          ALTER TABLE sessions ADD COLUMN read_version INTEGER NOT NULL DEFAULT 0;
          ALTER TABLE sessions ADD COLUMN manual INTEGER NOT NULL DEFAULT 0;
          -- Pre-revision history is a read baseline. Existing approvals are independent.
          CREATE TRIGGER readable AFTER UPDATE OF output,state ON sessions
          WHEN (NEW.state='running' AND NEW.output!='' AND OLD.revision=0)
             OR (OLD.state='running' AND NEW.state IN ('done','failed','interrupted') AND NEW.output!='')
          BEGIN
            UPDATE sessions SET head=head+1 WHERE id=NEW.thread;
            UPDATE sessions SET revision=(SELECT head FROM sessions WHERE id=NEW.thread) WHERE id=NEW.id;
          END;
          PRAGMA user_version=8; COMMIT;")?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 8 {
        let tx = db.unchecked_transaction()?;
        tx.execute_batch("ALTER TABLE sessions ADD COLUMN codex_total TEXT;")?;
        {
            let mut prior=tx.prepare("SELECT id,usage FROM sessions WHERE agent='codex' AND usage IS NOT NULL ORDER BY thread,ended,revision,rowid")?;
            let mut rows = prior.query([])?;
            while let Some(row) = rows.next()? {
                let usage = serde_json::from_str::<Usage>(&row.get::<_, String>(1)?)?;
                activity::codex_delta(&tx, &row.get::<_, String>(0)?, &usage)?;
            }
        }
        tx.execute_batch("PRAGMA user_version=9;")?;
        tx.commit()?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 9 {
        db.execute_batch(
            "BEGIN IMMEDIATE;
          ALTER TABLE sessions ADD COLUMN leader TEXT REFERENCES sessions(id) ON DELETE SET NULL;
          CREATE INDEX sessions_leader ON sessions(leader);
          PRAGMA user_version=10; COMMIT;",
        )?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 10 {
        db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN tools TEXT NOT NULL DEFAULT '[]'; PRAGMA user_version=11; COMMIT;")?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 11 {
        db.execute_batch("BEGIN IMMEDIATE;
        ALTER TABLE sessions ADD COLUMN steerable INTEGER NOT NULL DEFAULT 0;
        CREATE TABLE steering(id TEXT PRIMARY KEY,task TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,body TEXT NOT NULL,state TEXT NOT NULL DEFAULT 'pending');
        CREATE INDEX steering_task ON steering(task); PRAGMA user_version=12; COMMIT;")?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 12 {
        db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN fast INTEGER NOT NULL DEFAULT 0; PRAGMA user_version=13; COMMIT;")?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 13 {
        db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN worktree TEXT; PRAGMA user_version=14; COMMIT;")?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 14 {
        db.execute_batch(
            "BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN branch_key TEXT;
          ALTER TABLE sessions ADD COLUMN branch TEXT;
          CREATE UNIQUE INDEX session_branch_key ON sessions(branch_key);
          PRAGMA user_version=15; COMMIT;",
        )?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 15 {
        db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN peer_nonce TEXT; PRAGMA user_version=16; COMMIT;")?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 16 {
        db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN peer_writes INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE sessions ADD COLUMN peer_sent INTEGER NOT NULL DEFAULT 0; PRAGMA user_version=17; COMMIT;")?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 17 {
        db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN title_locked INTEGER NOT NULL DEFAULT 0; PRAGMA user_version=18; COMMIT;")?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 18 {
        db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN deny_tools INTEGER NOT NULL DEFAULT 0; PRAGMA user_version=19; COMMIT;")?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 19 {
        db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE steering ADD COLUMN accepted_at INTEGER; PRAGMA user_version=20; COMMIT;")?;
    }
    db.execute_batch("CREATE TEMP TABLE pairing(id INTEGER PRIMARY KEY,digest BLOB NOT NULL,expires INTEGER NOT NULL);")?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS message_keys(thread TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,local TEXT NOT NULL,delivery TEXT UNIQUE NOT NULL,hash BLOB NOT NULL,PRIMARY KEY(thread,local));")?;
    uploads::init(&db)?;
    messages::init(&db)?;
    scratch::init(&db)?;
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 23 {
        db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN plan INTEGER NOT NULL DEFAULT 0; PRAGMA user_version=24; COMMIT;")?;
    }
    devices::init(&db)?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS web_push(endpoint TEXT PRIMARY KEY,binding TEXT NOT NULL, revision TEXT UNIQUE NOT NULL)")?;
    graph::init(&db)?;
    receipts::init(&db)?;
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 25 {
        db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN manual_summary TEXT; PRAGMA user_version=26; COMMIT;")?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 26 {
        db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN translate_input INTEGER; ALTER TABLE sessions ADD COLUMN translated TEXT; PRAGMA user_version=27; COMMIT;")?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 27 {
        db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN summary_updated INTEGER; PRAGMA user_version=28; COMMIT;")?;
    }
    db.execute_batch("CREATE TABLE IF NOT EXISTS desktop_views(thread TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,machine TEXT NOT NULL,native TEXT NOT NULL,UNIQUE(machine,native));")?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS claude_previous(machine TEXT NOT NULL,native TEXT NOT NULL,thread TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,PRIMARY KEY(machine,native));")?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS codex_turns(task TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,turn TEXT NOT NULL);")?;
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 28 {
        db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE codex_turns ADD COLUMN total TEXT;
            UPDATE codex_turns SET total=(SELECT r.codex_total FROM sessions t JOIN sessions r ON r.id=t.thread
                WHERE t.id=codex_turns.task AND NOT EXISTS(SELECT 1 FROM sessions WHERE thread=t.thread AND rowid>t.rowid));
            PRAGMA user_version=29; COMMIT;")?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 29 {
        db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN launch_plan INTEGER NOT NULL DEFAULT 0; PRAGMA user_version=30; COMMIT;")?;
    }
    writes::init(&db)?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS codex_starts(machine TEXT NOT NULL,request TEXT NOT NULL,thread TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,options TEXT NOT NULL,PRIMARY KEY(machine,request));")?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS codex_continuations(thread TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,machine TEXT NOT NULL,native TEXT,UNIQUE(machine,native));")?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS imported(thread TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE);")?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS optional_questions(task TEXT REFERENCES sessions(id) ON DELETE CASCADE,key TEXT,details TEXT NOT NULL,PRIMARY KEY(task,key));")?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS job_wakes(thread TEXT REFERENCES sessions(id) ON DELETE CASCADE,name TEXT,run TEXT,prompt TEXT,settled INTEGER,PRIMARY KEY(thread,name,run));")?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS session_jobs(thread TEXT REFERENCES sessions(id) ON DELETE CASCADE,name TEXT,body TEXT NOT NULL,PRIMARY KEY(thread,name));")?;
    if path == "funfleet.sqlite" {
        db.execute_batch("CREATE TABLE IF NOT EXISTS translation_default(id INTEGER PRIMARY KEY,enabled INTEGER NOT NULL); INSERT OR IGNORE INTO translation_default VALUES(1,0);")?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS summary_contract(id INTEGER PRIMARY KEY,enabled INTEGER NOT NULL); INSERT OR IGNORE INTO summary_contract VALUES(1,0),(2,0);")?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS chat_summary(id INTEGER PRIMARY KEY,enabled INTEGER NOT NULL); INSERT OR IGNORE INTO chat_summary VALUES(1,0);")?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS follow_up(id INTEGER PRIMARY KEY, mode TEXT NOT NULL); INSERT OR IGNORE INTO follow_up VALUES(1,'queue');")?;
        github::init(&db)?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS pr_awareness(id INTEGER PRIMARY KEY,enabled INTEGER NOT NULL); INSERT OR IGNORE INTO pr_awareness VALUES(1,0);")?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS telegram_notices(chat INTEGER PRIMARY KEY,scope TEXT NOT NULL,bot TEXT NOT NULL); CREATE TABLE IF NOT EXISTS telegram_updates(id INTEGER PRIMARY KEY,received INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS telegram_bindings(telegram_id INTEGER PRIMARY KEY,namespace TEXT NOT NULL);")?;
        if !db.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('telegram_notices') WHERE name='last_update')",[],|r|r.get::<_,bool>(0))? {
            db.execute_batch("BEGIN;
                ALTER TABLE telegram_notices ADD COLUMN issued INTEGER NOT NULL DEFAULT 0;
                ALTER TABLE telegram_notices ADD COLUMN last_update INTEGER NOT NULL DEFAULT -1;
                COMMIT;")?;
        }
        if !db.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('telegram_bindings') WHERE name='scope')",[],|r|r.get::<_,bool>(0))? {
            db.execute_batch("ALTER TABLE telegram_bindings ADD COLUMN scope TEXT;")?;
        }
        db.execute_batch("CREATE TABLE IF NOT EXISTS title_settings(id INTEGER PRIMARY KEY, policy TEXT NOT NULL);
            INSERT OR IGNORE INTO title_settings VALUES(1,'allow_rename');")?;
        db.execute_batch(r#"CREATE TABLE IF NOT EXISTS hub_settings(id INTEGER PRIMARY KEY,defaults TEXT NOT NULL);
            INSERT OR IGNORE INTO hub_settings VALUES(1,'{"agent":"claude","models":{},"permissionMode":"default"}');"#)?;
    }
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS read_scope(id INTEGER PRIMARY KEY, scope TEXT NOT NULL);",
    )?;
    db.execute(
        "INSERT OR IGNORE INTO read_scope VALUES(1,?1)",
        [uuid::Uuid::new_v4().to_string()],
    )?;
    let read_scope = db.query_row("SELECT scope FROM read_scope WHERE id=1", [], |r| r.get(0))?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS codex_plans(thread TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE);
        CREATE TEMP TRIGGER forget_efforts AFTER UPDATE OF state ON sessions
        WHEN OLD.state='running' AND NEW.state!='running' BEGIN DELETE FROM live_efforts WHERE task=OLD.id; END;
        CREATE TEMP TRIGGER finish_first_turn AFTER UPDATE OF state ON sessions
        WHEN OLD.state='running' AND NEW.state!='running' AND NEW.thread!=NEW.id BEGIN
            UPDATE sessions SET state='anchor' WHERE id=NEW.thread AND state='waiting';
        END;
        CREATE TEMP TRIGGER plan_wakes AFTER INSERT ON sessions
        WHEN (NEW.id GLOB 'job-wake:*' OR NEW.id GLOB 'hapi-receipt:*') AND EXISTS(SELECT 1 FROM codex_plans WHERE thread=NEW.thread)
        BEGIN UPDATE sessions SET plan=1 WHERE id=NEW.id; END;")?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS codex_tiers(thread TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,tier TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS session_config(
        thread TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,model TEXT,effort TEXT);
        CREATE TEMP TRIGGER fast_wakes AFTER INSERT ON sessions
        WHEN (NEW.id GLOB 'job-wake:*' OR NEW.id GLOB 'hapi-receipt:*') AND EXISTS(SELECT 1 FROM codex_tiers WHERE thread=NEW.thread AND tier='fast')
        BEGIN UPDATE sessions SET fast=1 WHERE id=NEW.id; END;
        CREATE TEMP TRIGGER configure_wakes AFTER INSERT ON sessions
        WHEN (NEW.id GLOB 'job-wake:*' OR NEW.id GLOB 'hapi-receipt:*') AND EXISTS(SELECT 1 FROM session_config WHERE thread=NEW.thread)
        BEGIN UPDATE sessions SET (model,effort)=(SELECT model,effort FROM session_config WHERE thread=NEW.thread) WHERE id=NEW.id; END;")?;
    // Keep the original table name for existing databases. Both permission modes are per thread.
    db.execute_batch("CREATE TABLE IF NOT EXISTS opencode_modes(thread TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,mode TEXT NOT NULL);")?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS display_links(task TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,body TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS external_refs(thread TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,body TEXT NOT NULL);")?;
    sync::init(&db)?;
    Ok(Arc::new(Hub {
        account: identity::Account::load(
            &db,
            path == "funfleet.sqlite"
                && (identity::casdoor_only()? || env::var_os("FUNFLEET_TEAM_ORIGIN").is_none()),
        )?,
        read_scope,
        namespace: name.to_owned(),
        signer: ring::hmac::Key::generate(
            ring::hmac::HMAC_SHA256,
            &ring::rand::SystemRandom::new(),
        )
        .map_err(|_| "could not generate Hub signing key")?,
        owner: path == "funfleet.sqlite",
        inspections: Mutex::new(HashMap::new()),
        screens: Mutex::new(HashMap::new()),
        subscriptions: Mutex::new(HashMap::new()),
        db: Mutex::new(db),
        generation: uuid::Uuid::new_v4(),
        changes: tokio::sync::watch::channel(0).0,
        token,
        runners,
    }))
}
