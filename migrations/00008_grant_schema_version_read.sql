-- +goose Up

-- In Kubernetes each service waits, with its own login, until the database has the
-- migrations of its release (migrate wait). That needs to read the version table
-- goose keeps, and nothing else.
GRANT SELECT ON goose_db_version TO refdata, normalizer, detector, correlator, api;

-- +goose Down
REVOKE SELECT ON goose_db_version FROM refdata, normalizer, detector, correlator, api;
