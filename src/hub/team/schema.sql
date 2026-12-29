CREATE TABLE IF NOT EXISTS users(
    id TEXT PRIMARY KEY, name TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
    created INTEGER NOT NULL DEFAULT(unixepoch())
);
CREATE TABLE IF NOT EXISTS oidc_subjects(
    issuer TEXT NOT NULL, subject TEXT NOT NULL, user TEXT UNIQUE NOT NULL REFERENCES users(id),
    PRIMARY KEY(issuer,subject)
);
CREATE TABLE IF NOT EXISTS spaces(id TEXT PRIMARY KEY,name TEXT NOT NULL);
INSERT OR IGNORE INTO spaces VALUES('default','FunFleet');
CREATE TABLE IF NOT EXISTS space_members(
    space TEXT NOT NULL REFERENCES spaces(id),user TEXT NOT NULL REFERENCES users(id),
    role TEXT NOT NULL CHECK(role IN('owner','admin','member','guest')),PRIMARY KEY(space,user)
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
CREATE TABLE IF NOT EXISTS projects(
    id TEXT PRIMARY KEY,space TEXT NOT NULL REFERENCES spaces(id),name TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS team_model_policies(
    project TEXT PRIMARY KEY REFERENCES projects(id),policy TEXT NOT NULL CHECK(json_valid(policy))
);
CREATE TABLE IF NOT EXISTS project_members(
    project TEXT NOT NULL REFERENCES projects(id),user TEXT NOT NULL REFERENCES users(id),
    role TEXT NOT NULL CHECK(role IN('owner','admin','developer','viewer')),PRIMARY KEY(project,user)
);
CREATE UNIQUE INDEX IF NOT EXISTS project_owner ON project_members(project) WHERE role='owner';
CREATE INDEX IF NOT EXISTS project_access ON project_members(user,project);
CREATE TABLE IF NOT EXISTS project_resources(
    id TEXT PRIMARY KEY,project TEXT NOT NULL REFERENCES projects(id),machine TEXT NOT NULL,
    root TEXT NOT NULL,actions TEXT NOT NULL CHECK(json_valid(actions)),token TEXT NOT NULL UNIQUE,
    enabled INTEGER NOT NULL DEFAULT 1
);
CREATE UNIQUE INDEX IF NOT EXISTS project_machine ON project_resources(machine) WHERE enabled;
CREATE TABLE IF NOT EXISTS invitations(
    id TEXT PRIMARY KEY,proof TEXT NOT NULL UNIQUE,space TEXT NOT NULL REFERENCES spaces(id),
    project TEXT REFERENCES projects(id),role TEXT NOT NULL,issuer TEXT NOT NULL,
    expires INTEGER NOT NULL,remaining INTEGER NOT NULL,revoked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS invitation_uses(
    invitation TEXT NOT NULL REFERENCES invitations(id),user TEXT NOT NULL REFERENCES users(id),
    PRIMARY KEY(invitation,user)
);
CREATE TABLE IF NOT EXISTS audit_log(
    seq INTEGER PRIMARY KEY,space TEXT NOT NULL,user TEXT NOT NULL,action TEXT NOT NULL,
    target TEXT NOT NULL,created INTEGER NOT NULL DEFAULT(unixepoch())
);
CREATE INDEX IF NOT EXISTS audit_space ON audit_log(space,seq);
CREATE TABLE IF NOT EXISTS legacy_claims(
    namespace TEXT NOT NULL,thread TEXT NOT NULL,user TEXT NOT NULL REFERENCES users(id),
    space TEXT NOT NULL,created INTEGER NOT NULL DEFAULT(unixepoch()),PRIMARY KEY(namespace,thread)
);
