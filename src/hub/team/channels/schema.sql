-- No plaintext challenge, session token, OAuth grant or webhook is stored here.
-- Scope is provider + app_id + tenant. Credential rotation preserves this identity.
CREATE TABLE IF NOT EXISTS channel_control(
    app TEXT NOT NULL, scope TEXT NOT NULL, paused INTEGER NOT NULL DEFAULT 0,
    next_at INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(app,scope)
);
CREATE TABLE IF NOT EXISTS channel_limits(
    kind TEXT NOT NULL,bucket TEXT NOT NULL,until_at INTEGER NOT NULL,count INTEGER NOT NULL,
    PRIMARY KEY(kind,bucket)
);
CREATE TABLE IF NOT EXISTS channel_proofs(
    scope TEXT NOT NULL,proof TEXT NOT NULL,expires INTEGER NOT NULL,PRIMARY KEY(scope,proof)
);
-- A short-lived cutoff, not an identity binding. An empty subject_hash
-- applies to the entire app, including people who never completed pairing.
CREATE TABLE IF NOT EXISTS channel_revocations(
    scope TEXT NOT NULL,subject_hash TEXT NOT NULL,revoked_at INTEGER NOT NULL,
    PRIMARY KEY(scope,subject_hash)
);
CREATE TABLE IF NOT EXISTS channel_pairings(
    id TEXT PRIMARY KEY,app TEXT NOT NULL,scope TEXT NOT NULL,space TEXT NOT NULL,
    subject TEXT NOT NULL,code TEXT UNIQUE NOT NULL,proof TEXT UNIQUE NOT NULL,
    expires INTEGER NOT NULL,user TEXT,session TEXT,approved INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS external_identities(
    scope TEXT NOT NULL,subject TEXT NOT NULL,user TEXT NOT NULL,PRIMARY KEY(scope,subject)
);
CREATE TABLE IF NOT EXISTS channel_connections(
    id TEXT PRIMARY KEY,app TEXT NOT NULL,scope TEXT NOT NULL,space TEXT NOT NULL,
    user TEXT NOT NULL,subject TEXT NOT NULL,account TEXT NOT NULL,session TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    created INTEGER NOT NULL DEFAULT(unixepoch())
);
CREATE UNIQUE INDEX IF NOT EXISTS channel_one_link ON channel_connections(scope,subject) WHERE active=1;
CREATE UNIQUE INDEX IF NOT EXISTS channel_device ON channel_connections(session) WHERE active=1;
CREATE INDEX IF NOT EXISTS channel_user ON channel_connections(space,user,active);
CREATE TABLE IF NOT EXISTS channel_bots(
    scope TEXT NOT NULL,subject TEXT NOT NULL,started INTEGER NOT NULL,
    message_id INTEGER NOT NULL DEFAULT 0,active INTEGER NOT NULL DEFAULT 1,PRIMARY KEY(scope,subject)
);
CREATE TABLE IF NOT EXISTS channel_previews(
    id TEXT PRIMARY KEY,connection TEXT NOT NULL,session TEXT NOT NULL,room TEXT NOT NULL,
    generation INTEGER NOT NULL,policy TEXT NOT NULL,mode TEXT NOT NULL,thread TEXT,
    previous TEXT,expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS channel_routes(
    id TEXT PRIMARY KEY,connection TEXT NOT NULL,room TEXT NOT NULL,generation INTEGER NOT NULL,
    mode TEXT NOT NULL CHECK(mode IN ('notice','full')),thread TEXT,
    granted_at INTEGER NOT NULL DEFAULT 0,
    UNIQUE(connection,room),UNIQUE(connection,thread)
);
CREATE INDEX IF NOT EXISTS channel_room ON channel_routes(room);
-- One accepted template grant can cover one future message in one route.
-- A retry resumes the reservation of its own delivery only.
CREATE TABLE IF NOT EXISTS channel_consents(
    route TEXT PRIMARY KEY REFERENCES channel_routes(id) ON DELETE CASCADE,
    after_row INTEGER NOT NULL,claim TEXT,template TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS channel_inbound(
    scope TEXT NOT NULL,event TEXT NOT NULL,external TEXT NOT NULL,state TEXT NOT NULL,stamp TEXT NOT NULL,
    created INTEGER NOT NULL DEFAULT(unixepoch()),PRIMARY KEY(scope,event),UNIQUE(scope,external)
);
-- A short-lived draft belongs to one device. The membership snapshot prevents
-- republishing an old draft after leave/rejoin or into a newly joined room.
CREATE TABLE IF NOT EXISTS channel_drafts(
    id TEXT PRIMARY KEY,connection TEXT NOT NULL,event TEXT NOT NULL,body TEXT NOT NULL,
    choices TEXT NOT NULL,expires INTEGER NOT NULL,preview TEXT UNIQUE,session TEXT,room TEXT,version INTEGER
);
CREATE TABLE IF NOT EXISTS channel_external_messages(
    connection TEXT NOT NULL,chat TEXT NOT NULL,external TEXT NOT NULL,
    direction TEXT NOT NULL,route TEXT NOT NULL,message TEXT NOT NULL,expires INTEGER NOT NULL,
    PRIMARY KEY(connection,chat,external,direction)
);
-- Store only references. Render current, still readable text immediately before dispatch.
CREATE TABLE IF NOT EXISTS channel_deliveries(
    id TEXT PRIMARY KEY,connection TEXT NOT NULL,route TEXT NOT NULL,room TEXT NOT NULL,
    message TEXT NOT NULL,version INTEGER NOT NULL,seq INTEGER NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending',attempts INTEGER NOT NULL DEFAULT 0,
    reason TEXT NOT NULL DEFAULT '',due INTEGER NOT NULL DEFAULT(unixepoch()),
    receipt TEXT,redact INTEGER NOT NULL DEFAULT 0,
    created INTEGER NOT NULL DEFAULT(unixepoch()),UNIQUE(route,message,version)
);
CREATE INDEX IF NOT EXISTS channel_ready ON channel_deliveries(state,due);
CREATE INDEX IF NOT EXISTS channel_order ON channel_deliveries(route,seq,state);
CREATE INDEX IF NOT EXISTS channel_message ON channel_deliveries(message,version);
-- A missing platform receipt is not proof of failure.
UPDATE channel_deliveries SET state='unknown',reason='restart' WHERE state='sending';
UPDATE channel_deliveries SET state='copied',reason='recall_unconfirmed' WHERE state='recalling';
