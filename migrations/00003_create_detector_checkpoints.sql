-- +goose Up

-- Saved detector state, one row per partition of routing.normalized, so a
-- restarted detector resumes from a recent save instead of rebuilding from a
-- snapshot that may be hours old.
CREATE SCHEMA detector;

-- UNLOGGED: checkpoints can always be rebuilt from a RIS snapshot, so they skip
-- the write-ahead log. That avoids gigabytes of WAL per day for large rows
-- rewritten every few minutes. After a PostgreSQL crash the table is empty and the
-- detector rebuilds from the snapshot.
CREATE UNLOGGED TABLE detector.checkpoints (
    topic          text        NOT NULL,
    partition      integer     NOT NULL,
    kafka_offset   bigint      NOT NULL,
    snapshot_time  timestamptz NOT NULL,
    format_version smallint    NOT NULL,
    state          bytea       NOT NULL,
    saved_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (topic, partition)
);
COMMENT ON TABLE detector.checkpoints IS 'Compressed detector state per Kafka partition (rebuildable from a RIS snapshot)';

GRANT USAGE ON SCHEMA detector TO detector;
GRANT SELECT, INSERT, UPDATE ON detector.checkpoints TO detector;

-- +goose Down
DROP SCHEMA detector CASCADE;
