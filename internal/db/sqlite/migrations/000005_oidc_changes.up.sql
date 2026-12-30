CREATE TABLE
    oidc_clients (
                     id TEXT PRIMARY KEY NOT NULL,
                     name TEXT NOT NULL,
                     secret_hash TEXT NOT NULL,
                     secret_timestamp INTEGER NOT NULL,
                     enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
                     allow_all_users INTEGER NOT NULL DEFAULT 0 CHECK (allow_all_users IN (0, 1)),
                     redirect_uris TEXT NOT NULL DEFAULT '[]' CHECK (
                         json_valid (redirect_uris)
                             AND json_type (redirect_uris) = 'array'
                         ),
                     allowed_roles TEXT NOT NULL DEFAULT '[]' CHECK (
                         json_valid (allowed_roles)
                             AND json_type (allowed_roles) = 'array'
                         ),
                     exposed_roles TEXT NOT NULL DEFAULT '[]' CHECK (
                         json_valid (exposed_roles)
                             AND json_type (exposed_roles) = 'array'
                         ),
                     scopes TEXT NOT NULL DEFAULT '["openid"]' CHECK (
                         json_valid (scopes)
                             AND json_type (scopes) = 'array'
                         ),
                     created_at INTEGER NOT NULL,
                     updated_at INTEGER NOT NULL
);

CREATE UNIQUE INDEX oidc_clients_name_uindex ON oidc_clients(name);

CREATE TABLE oidc_signing_keys (
    id TEXT PRIMARY KEY NOT NULL,
    algorithm TEXT NOT NULL,
    private_key BLOB,
    public_key BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    retired_at INTEGER,
    expires_at INTEGER,

    CHECK ((retired_at IS NULL AND private_key IS NOT NULL) OR (retired_at IS NOT NULL AND private_key IS NULL)),
    CHECK ((retired_at IS NULL AND expires_at IS NULL) OR (retired_at IS NOT NULL AND expires_at IS NOT NULL AND expires_at > retired_at))
);

CREATE UNIQUE INDEX oidc_single_active_signing_key ON oidc_signing_keys ((1)) WHERE retired_at IS NULL;

ALTER TABLE users ADD COLUMN email TEXT;
