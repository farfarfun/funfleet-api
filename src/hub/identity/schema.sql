CREATE TABLE IF NOT EXISTS users(
    id TEXT PRIMARY KEY, name TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
    created INTEGER NOT NULL DEFAULT(unixepoch())
);
CREATE TABLE IF NOT EXISTS oidc_subjects(
    issuer TEXT NOT NULL, subject TEXT NOT NULL, user TEXT UNIQUE NOT NULL REFERENCES users(id),
    PRIMARY KEY(issuer,subject)
);
CREATE TABLE IF NOT EXISTS login_sessions(
    session TEXT PRIMARY KEY,id TEXT NOT NULL UNIQUE,user TEXT NOT NULL REFERENCES users(id),
    device TEXT NOT NULL,sid TEXT,space TEXT,created INTEGER NOT NULL DEFAULT(unixepoch()),
    expires INTEGER NOT NULL,revoked INTEGER,auth_time INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS login_user ON login_sessions(user,expires);
CREATE TABLE IF NOT EXISTS logout_events(jti TEXT PRIMARY KEY,created INTEGER NOT NULL DEFAULT(unixepoch()));
-- Interrupting or restoring a login must force a fresh authorization request.
CREATE TEMP TABLE oidc_flows(
    state TEXT PRIMARY KEY,browser TEXT NOT NULL,verifier TEXT NOT NULL,nonce TEXT NOT NULL,
    invitation TEXT,bootstrap INTEGER NOT NULL,device TEXT NOT NULL,expires INTEGER NOT NULL
);
CREATE TEMP TABLE upstream_tokens(
    session TEXT PRIMARY KEY,token TEXT NOT NULL,subject TEXT NOT NULL,checked INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log(
    seq INTEGER PRIMARY KEY,space TEXT NOT NULL,user TEXT NOT NULL,action TEXT NOT NULL,
    target TEXT NOT NULL,created INTEGER NOT NULL DEFAULT(unixepoch())
);
CREATE INDEX IF NOT EXISTS audit_space ON audit_log(space,seq);
CREATE TABLE IF NOT EXISTS spaces(id TEXT PRIMARY KEY,name TEXT NOT NULL);
INSERT OR IGNORE INTO spaces VALUES('default','FunFleet');
CREATE TABLE IF NOT EXISTS space_members(
    space TEXT NOT NULL REFERENCES spaces(id),user TEXT NOT NULL REFERENCES users(id),
    role TEXT NOT NULL CHECK(role IN('owner','admin','member','guest')),PRIMARY KEY(space,user)
);
