CREATE TABLE IF NOT EXISTS team_proposals(
    id TEXT PRIMARY KEY,space TEXT NOT NULL,user TEXT NOT NULL,
    request TEXT NOT NULL CHECK(json_valid(request)),fingerprint TEXT NOT NULL,source_digest TEXT,
    agent_snapshot TEXT,version INTEGER NOT NULL DEFAULT 1, expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS team_tasks(
    generation INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT UNIQUE NOT NULL,
    proposal TEXT UNIQUE NOT NULL REFERENCES team_proposals(id),
    space TEXT NOT NULL,project TEXT NOT NULL,room TEXT NOT NULL,user TEXT NOT NULL,
    agent TEXT NOT NULL,recipient TEXT NOT NULL,resource TEXT NOT NULL,session TEXT NOT NULL,
    confirm_key TEXT NOT NULL, created INTEGER NOT NULL DEFAULT(unixepoch()),
    state TEXT NOT NULL DEFAULT 'queued' CHECK(state IN('queued','running','waiting','stopping','completed','failed','cancelled','unknown')),
    progress TEXT NOT NULL DEFAULT 'QUEUED',result TEXT,
    expires INTEGER NOT NULL,lease TEXT,seen INTEGER, UNIQUE(space,user,confirm_key)
);
CREATE INDEX IF NOT EXISTS team_task_list ON team_tasks(space,generation);
CREATE INDEX IF NOT EXISTS team_task_state ON team_tasks(resource,state);
CREATE UNIQUE INDEX IF NOT EXISTS team_task_occupied ON team_tasks(resource)
    WHERE state IN('running','waiting','stopping','unknown');
CREATE TRIGGER IF NOT EXISTS team_task_fixed
    BEFORE UPDATE OF generation,id,proposal,space,project,room,user,agent,recipient,resource,session,confirm_key,created ON team_tasks
    BEGIN SELECT raise(ABORT,'immutable team task'); END;
CREATE TABLE IF NOT EXISTS task_approvals(
    id TEXT PRIMARY KEY,task TEXT NOT NULL UNIQUE REFERENCES team_tasks(id),digest TEXT NOT NULL,
    operation TEXT NOT NULL CHECK(json_valid(operation)),expires INTEGER NOT NULL,status TEXT NOT NULL DEFAULT 'pending',
    approver TEXT,approved INTEGER,consumed INTEGER
);
CREATE TABLE IF NOT EXISTS task_publications(
    id TEXT PRIMARY KEY,task TEXT NOT NULL REFERENCES team_tasks(id),user TEXT NOT NULL,session TEXT NOT NULL,
    room TEXT NOT NULL,version INTEGER NOT NULL,audience TEXT NOT NULL,
    summary TEXT NOT NULL,expires INTEGER NOT NULL, message TEXT
);
-- Never replay a previously claimed operation when its side effects are unknown.
UPDATE team_tasks SET state='unknown',progress='HUB_RESTART' WHERE state IN('running','waiting','stopping');
UPDATE team_tasks SET state='cancelled',progress='HUB_RESTART' WHERE state='queued';
UPDATE task_approvals SET status='expired' WHERE status IN ('pending','approved');
