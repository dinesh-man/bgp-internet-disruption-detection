-- +goose Up

-- Sources identify their versions differently (Unix seconds, Unix milliseconds,
-- YYYYMMDD dates, an HTTP date). Keep that identifier verbatim under a clearer name
-- and add one uniform, queryable publication time.
ALTER TABLE refdata.load_runs RENAME COLUMN version TO source_version;
ALTER TABLE refdata.load_runs ADD COLUMN published_at timestamptz;

-- Backfill existing rows from their source_version. Applied in UTC.
SET LOCAL TimeZone = 'UTC';
UPDATE refdata.load_runs SET published_at = CASE
    WHEN source_version ~ '^[0-9]{13}$' THEN to_timestamp(source_version::bigint / 1000.0)
    WHEN source_version ~ '^[0-9]{10}$' THEN to_timestamp(source_version::bigint)
    WHEN source_version ~ '^[0-9]{8}$'  THEN to_date(source_version, 'YYYYMMDD')::timestamptz
    WHEN source_version ~ '^[A-Z][a-z]{2}, [0-9]{2} [A-Z][a-z]{2} [0-9]{4} [0-9:]{8} GMT$'
        THEN to_timestamp(left(source_version, 25), 'Dy, DD Mon YYYY HH24:MI:SS')
END;

COMMENT ON COLUMN refdata.load_runs.source_version IS 'The source''s own version identifier, stored verbatim (serial or HTTP Last-Modified)';
COMMENT ON COLUMN refdata.load_runs.published_at IS 'When the source published the file (HTTP Last-Modified), in UTC';

-- +goose Down
ALTER TABLE refdata.load_runs DROP COLUMN published_at;
ALTER TABLE refdata.load_runs RENAME COLUMN source_version TO version;
