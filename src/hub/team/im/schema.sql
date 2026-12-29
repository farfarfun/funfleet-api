CREATE TABLE IF NOT EXISTS im_rooms(
    id TEXT PRIMARY KEY, space TEXT NOT NULL, project TEXT, name TEXT NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN('direct','group')), owner TEXT NOT NULL,
    seq INTEGER NOT NULL DEFAULT 0, version INTEGER NOT NULL DEFAULT 1,
    mode TEXT NOT NULL DEFAULT 'mention', host TEXT,
    external TEXT NOT NULL DEFAULT 'off', allow_model INTEGER NOT NULL DEFAULT 0,
    closed INTEGER NOT NULL DEFAULT 0, updated INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX IF NOT EXISTS im_rooms_project ON im_rooms(project,closed);
CREATE TABLE IF NOT EXISTS im_members(
    room TEXT NOT NULL REFERENCES im_rooms(id), kind TEXT NOT NULL CHECK(kind IN('user','agent')),
    member TEXT NOT NULL, generation INTEGER NOT NULL DEFAULT 1,
    visible_from INTEGER NOT NULL, last_read INTEGER NOT NULL,
    active INTEGER NOT NULL DEFAULT 1, guest INTEGER NOT NULL DEFAULT 0,
    pinned INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(room,member)
);
CREATE INDEX IF NOT EXISTS im_members_actor ON im_members(member,kind,active,room);
CREATE TABLE IF NOT EXISTS im_invites(
    digest BLOB PRIMARY KEY, room TEXT NOT NULL REFERENCES im_rooms(id), version INTEGER NOT NULL,
    expires INTEGER NOT NULL, used_by TEXT, generation INTEGER,
    invitation_id TEXT NOT NULL UNIQUE, recipient TEXT REFERENCES users(id),
    issuer TEXT NOT NULL REFERENCES users(id), project_member INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS im_messages(
    id TEXT PRIMARY KEY, room TEXT NOT NULL REFERENCES im_rooms(id), seq INTEGER NOT NULL,
    kind TEXT NOT NULL, author TEXT NOT NULL, author_kind TEXT NOT NULL, author_name TEXT NOT NULL,
    generation INTEGER NOT NULL, origin TEXT NOT NULL, client_key TEXT NOT NULL, fingerprint BLOB NOT NULL,
    text TEXT NOT NULL, topic TEXT NOT NULL, reply_to TEXT REFERENCES im_messages(id),
    mentions TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1, withdrawn INTEGER NOT NULL DEFAULT 0,
    task TEXT, created INTEGER NOT NULL DEFAULT(unixepoch()),
    UNIQUE(room,seq), UNIQUE(room,author_kind,author,client_key)
);
CREATE INDEX IF NOT EXISTS im_messages_recent ON im_messages(room,topic,seq);
CREATE INDEX IF NOT EXISTS im_messages_author ON im_messages(author,created);
CREATE TABLE IF NOT EXISTS im_events(
    room TEXT NOT NULL REFERENCES im_rooms(id), seq INTEGER NOT NULL,
    kind TEXT NOT NULL, message TEXT, PRIMARY KEY(room,seq)
);
CREATE TABLE IF NOT EXISTS im_attachments(
    id TEXT PRIMARY KEY, room TEXT NOT NULL REFERENCES im_rooms(id), uploader TEXT NOT NULL,
    generation INTEGER NOT NULL, message TEXT REFERENCES im_messages(id), name TEXT NOT NULL,
    mime TEXT NOT NULL, data BLOB NOT NULL, created INTEGER NOT NULL DEFAULT(unixepoch())
);
CREATE INDEX IF NOT EXISTS im_files_owner ON im_attachments(uploader,created);
CREATE INDEX IF NOT EXISTS im_files_message ON im_attachments(message);

-- A broader policy does not authorize retroactive model uploads. Replies
-- generated in an internal-only audience retain that boundary after role changes.
CREATE TABLE IF NOT EXISTS im_model_floor(
    room TEXT PRIMARY KEY REFERENCES im_rooms(id), seq INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS im_private_replies(
    id TEXT PRIMARY KEY REFERENCES im_messages(id)
);
CREATE VIEW IF NOT EXISTS im_restricted AS
    SELECT id FROM im_private_replies UNION ALL SELECT id FROM im_messages WHERE task IS NOT NULL;
CREATE INDEX IF NOT EXISTS im_task_cards ON im_messages(id) WHERE task IS NOT NULL;
