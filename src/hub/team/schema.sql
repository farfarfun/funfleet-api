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
CREATE TABLE IF NOT EXISTS legacy_claims(
    namespace TEXT NOT NULL,thread TEXT NOT NULL,user TEXT NOT NULL REFERENCES users(id),
    space TEXT NOT NULL,created INTEGER NOT NULL DEFAULT(unixepoch()),PRIMARY KEY(namespace,thread)
);
