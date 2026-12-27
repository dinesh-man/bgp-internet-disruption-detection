-- +goose Up

-- Data the API itself owns. Its login may read and write here, and only read the
-- incidents schema.
CREATE SCHEMA api;

-- Evidence exports, built asynchronously by workers in the API. A caller sees
-- only their own (owner = the token's subject, a random ID from the identity
-- provider; no names, e-mail addresses or credentials are stored).
CREATE TABLE api.exports (
    id              text        PRIMARY KEY,
    owner           text        NOT NULL,
    idempotency_key text,
    request         jsonb       NOT NULL,
    request_hash    text        NOT NULL,     -- detects a key reused for a different request
    status          text        NOT NULL CHECK (status IN ('queued', 'running', 'succeeded', 'failed')),
    created_at      timestamptz NOT NULL DEFAULT now(),
    started_at      timestamptz,
    finished_at     timestamptz,
    lease_until     timestamptz,              -- a running job whose lease expired is claimed again
    attempts        integer     NOT NULL DEFAULT 0,
    incidents       integer,
    chunks          integer,
    expires_at      timestamptz,              -- the result is deleted then (TTL in MongoDB)
    error           text
);
CREATE UNIQUE INDEX exports_owner_key ON api.exports (owner, idempotency_key) WHERE idempotency_key IS NOT NULL;
CREATE INDEX exports_owner_created ON api.exports (owner, created_at DESC, id DESC);
CREATE INDEX exports_pending ON api.exports (created_at) WHERE status IN ('queued', 'running');

GRANT USAGE ON SCHEMA api TO api;
GRANT SELECT, INSERT, UPDATE ON api.exports TO api;

-- +goose Down
DROP SCHEMA api CASCADE;
