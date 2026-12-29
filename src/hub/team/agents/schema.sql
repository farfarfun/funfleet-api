CREATE TABLE IF NOT EXISTS team_assets(
    id TEXT PRIMARY KEY, space TEXT NOT NULL, owner TEXT NOT NULL, kind TEXT NOT NULL,
    scope TEXT NOT NULL, project TEXT, head INTEGER NOT NULL DEFAULT 1,
    scope_since INTEGER NOT NULL DEFAULT 1,
    published INTEGER, enabled INTEGER NOT NULL DEFAULT 1, archived INTEGER NOT NULL DEFAULT 0,
    builtin INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL DEFAULT(unixepoch())
);
CREATE INDEX IF NOT EXISTS team_asset_scope ON team_assets(space,kind,scope,project);
CREATE TABLE IF NOT EXISTS team_asset_versions(
    asset TEXT NOT NULL REFERENCES team_assets(id), version INTEGER NOT NULL,
    body TEXT NOT NULL CHECK(json_valid(body)), reviewed_by TEXT, created INTEGER NOT NULL DEFAULT(unixepoch()),
    PRIMARY KEY(asset,version)
);
CREATE VIEW IF NOT EXISTS team_agents AS
    SELECT a.*,v.body, v.body->>'name' AS name FROM team_assets a JOIN team_asset_versions v
    ON v.asset=a.id AND v.version=a.published WHERE a.kind='agent';
INSERT OR IGNORE INTO team_assets(id,space,owner,kind,scope,published,builtin)
    VALUES('codex','*','','agent','space',1,1);
INSERT OR IGNORE INTO team_asset_versions(asset,version,body,reviewed_by)
    VALUES('codex',1,'{"name":"Codex","persona":"Discuss the current topic concisely. Answer in the user language.","rules":"No tools, no execution.","engine":"codex","model":"","skills":[],"proactive":false}','system');

-- A project can narrow an Agent's existing capabilities and pin private
-- skills without changing the shared persona or another project's grants.
CREATE TABLE IF NOT EXISTS team_project_agents(
    project TEXT NOT NULL REFERENCES projects(id), agent TEXT NOT NULL REFERENCES team_assets(id),
    version INTEGER NOT NULL CHECK(version>0), actions TEXT NOT NULL CHECK(json_valid(actions)),
    skills TEXT NOT NULL CHECK(json_valid(skills)), PRIMARY KEY(project,agent)
);
CREATE INDEX IF NOT EXISTS team_project_agent_id ON team_project_agents(agent,project);

-- A guest may address this identity only in an authorized room. Project
-- grants can narrow it. Never project the original body or its dependencies.
CREATE VIEW IF NOT EXISTS team_guest_agents AS
    SELECT c.id AS room, a.id, m.generation, a.name, a.published, a.body->>'engine' AS engine,
           a.body->>'model' AS model, a.body->>'proactive' AS proactive,
           CASE WHEN a.builtin THEN a.body->>'persona' ELSE a.body->>'guest_persona' END AS persona
    FROM im_rooms c JOIN im_members m ON m.room=c.id AND m.kind='agent' AND m.active
    JOIN team_agents a ON a.id=m.member AND (a.builtin OR a.space=c.space)
    LEFT JOIN team_project_agents p ON p.project=c.project AND p.agent=a.id
    WHERE NOT c.closed AND a.enabled AND NOT a.archived AND a.scope='space'
        AND EXISTS(SELECT 1 FROM team_asset_versions v WHERE v.asset=a.id
            AND v.version=a.published AND v.reviewed_by IS NOT NULL)
        AND (a.builtin OR length(a.body->>'guest_persona')>0)
        AND (p.project IS NULL OR EXISTS(
            SELECT 1 FROM json_each(p.actions) WHERE value IN ('mention','host','active')));

CREATE TABLE IF NOT EXISTS team_memories(
    id TEXT PRIMARY KEY, space TEXT NOT NULL, agent TEXT NOT NULL REFERENCES team_assets(id),
    author TEXT NOT NULL, scope TEXT NOT NULL, target TEXT NOT NULL, kind TEXT NOT NULL, text TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1, status TEXT NOT NULL, reviewer TEXT, expires INTEGER,
    source TEXT REFERENCES im_messages(id), source_version INTEGER, room TEXT, seq INTEGER,
    created INTEGER NOT NULL DEFAULT(unixepoch()), updated INTEGER NOT NULL DEFAULT(unixepoch())
);
CREATE INDEX IF NOT EXISTS team_memories_scope ON team_memories(space,agent,scope,target,status);
CREATE INDEX IF NOT EXISTS team_memories_source ON team_memories(source);
CREATE INDEX IF NOT EXISTS team_memories_due ON team_memories(expires)
    WHERE expires IS NOT NULL AND status IN ('pending','active','rejected');
CREATE TABLE IF NOT EXISTS im_discussions(
    id TEXT PRIMARY KEY,room TEXT NOT NULL REFERENCES im_rooms(id),topic TEXT NOT NULL,
    trigger_id TEXT NOT NULL UNIQUE REFERENCES im_messages(id),initiator TEXT NOT NULL,session TEXT,
    room_version INTEGER NOT NULL,mode TEXT NOT NULL,host TEXT,status TEXT NOT NULL,reason TEXT,
    generation INTEGER NOT NULL DEFAULT 1,budget INTEGER NOT NULL,max_calls INTEGER NOT NULL,
    calls INTEGER NOT NULL DEFAULT 0,tokens INTEGER NOT NULL DEFAULT 0,
    deadline INTEGER NOT NULL,plan TEXT NOT NULL,skills TEXT NOT NULL,preview TEXT,
    created INTEGER NOT NULL DEFAULT(unixepoch())
);
CREATE UNIQUE INDEX IF NOT EXISTS im_discussions_active ON im_discussions(room,topic)
    WHERE status IN('queued','running','stopping');
CREATE INDEX IF NOT EXISTS im_discussions_queue ON im_discussions(status,created);
CREATE TABLE IF NOT EXISTS im_discussion_inputs(
    message TEXT PRIMARY KEY REFERENCES im_messages(id),
    discussion TEXT NOT NULL REFERENCES im_discussions(id),
    generation INTEGER NOT NULL, session TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS im_discussion_inputs_turn ON im_discussion_inputs(discussion,generation);
CREATE VIEW IF NOT EXISTS im_accepting_inputs AS
    SELECT d.id,d.room,d.topic,d.generation,t.seq AS trigger_seq FROM im_discussions d
    JOIN im_rooms c ON c.id=d.room AND c.version=d.room_version AND c.allow_model AND NOT c.closed
    JOIN im_messages t ON t.id=d.trigger_id AND NOT t.withdrawn
    WHERE d.deadline>unixepoch() AND d.calls<d.max_calls
    AND (d.status='queued' OR (d.status='running' AND
        (d.calls<json_array_length(d.plan) OR (d.mode='host' AND d.calls=1))))
    AND (SELECT count(*) FROM im_discussion_inputs WHERE discussion=d.id)<8;
CREATE TABLE IF NOT EXISTS im_turns(
    id TEXT PRIMARY KEY,discussion TEXT NOT NULL REFERENCES im_discussions(id),step INTEGER NOT NULL,
    agent TEXT NOT NULL,version INTEGER NOT NULL,status TEXT NOT NULL,role TEXT NOT NULL,
    skills TEXT NOT NULL,memories TEXT NOT NULL,sources TEXT NOT NULL,model TEXT NOT NULL,
    reserved INTEGER NOT NULL,used INTEGER,started INTEGER NOT NULL DEFAULT(unixepoch()),
    UNIQUE(discussion,step)
);
-- Only index text that actually reached a completed assistant reply.
CREATE TABLE IF NOT EXISTS im_reply_inputs(
    kind TEXT NOT NULL CHECK(kind IN ('message','memory')), source TEXT NOT NULL,
    reply TEXT NOT NULL REFERENCES im_messages(id), PRIMARY KEY(kind,source,reply)
) WITHOUT ROWID;
