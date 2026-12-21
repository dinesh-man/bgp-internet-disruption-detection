-- +goose Up

-- Reference data written by the refdata job and read by the normalizer.
CREATE SCHEMA refdata;

-- Address blocks delegated by the five Regional Internet Registries and the
-- country each is registered to (not necessarily where it is used).
CREATE TABLE refdata.address_blocks (
    prefix       cidr PRIMARY KEY,
    country      char(2) NOT NULL,
    registry     text NOT NULL,
    status       text NOT NULL,
    delegated_on date
);
-- Supports "which block contains this prefix?" lookups (prefix >>= $1).
CREATE INDEX address_blocks_prefix_gist ON refdata.address_blocks USING gist (prefix inet_ops);

-- Networks (autonomous systems) with their registered name and country.
CREATE TABLE refdata.networks (
    asn     bigint PRIMARY KEY CHECK (asn BETWEEN 0 AND 4294967295),
    name    text NOT NULL,
    org     text NOT NULL,
    country char(2)
);

-- Which version of each source every load used, for traceability of reports.
CREATE TABLE refdata.load_runs (
    id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    loaded_at timestamptz NOT NULL DEFAULT now(),
    source    text NOT NULL,
    version   text NOT NULL,
    checksum  text NOT NULL,
    rows      integer NOT NULL
);
CREATE INDEX load_runs_loaded_at ON refdata.load_runs (loaded_at DESC);

-- Least privilege: the refdata job reads and writes rows but cannot change the
-- schema; readers (the normalizer) can only select.
GRANT USAGE ON SCHEMA refdata TO refdata, refdata_reader;
GRANT SELECT, INSERT, DELETE ON ALL TABLES IN SCHEMA refdata TO refdata;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA refdata TO refdata;
GRANT SELECT ON ALL TABLES IN SCHEMA refdata TO refdata_reader;

-- +goose Down
DROP SCHEMA refdata CASCADE;
