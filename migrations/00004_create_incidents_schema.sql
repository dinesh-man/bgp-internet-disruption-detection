-- +goose Up

-- Incidents built by the correlator from routing.anomalies: the system of record
-- for what the platform reports. Evidence documents follow in MongoDB (Step 5b).
CREATE SCHEMA incidents;

CREATE TABLE incidents.incidents (
    id                text        PRIMARY KEY, -- deterministic: kind, network, new origin, start
    kind              text        NOT NULL CHECK (kind IN ('visibility_loss', 'possible_hijack')),
    status            text        NOT NULL CHECK (status IN ('open', 'closed')),
    asn               bigint      NOT NULL,    -- affected network
    network_name      text        NOT NULL DEFAULT '',
    country           char(2),                 -- registered country of the affected network
    new_origin        bigint,                  -- possible_hijack: the unexpected origin
    new_origin_name   text,
    started_at        timestamptz NOT NULL,
    ended_at          timestamptz,
    updated_at        timestamptz NOT NULL DEFAULT now(),
    network_prefixes  integer,                 -- the network's normal prefix count; NULL if unknown
    affected_prefixes integer     NOT NULL,    -- prefixes that took part so far
    current_prefixes  integer     NOT NULL,    -- prefixes affected right now
    peak_prefixes     integer     NOT NULL,
    warming_up        boolean     NOT NULL DEFAULT false,
    summary           text        NOT NULL
);
CREATE INDEX incidents_status_started ON incidents.incidents (status, started_at DESC);
CREATE INDEX incidents_asn_started ON incidents.incidents (asn, started_at DESC);
CREATE INDEX incidents_country_started ON incidents.incidents (country, started_at DESC);

-- Prefix-level anomalies the correlator is tracking: those inside an incident
-- (kept as its timeline) and open ones still below the incident threshold (so the
-- state survives restarts; deleted when they end without joining an incident).
CREATE TABLE incidents.anomalies (
    anomaly_id     text        PRIMARY KEY,
    asn            bigint      NOT NULL,       -- affected network (the Kafka key)
    kind           text        NOT NULL,
    prefix         cidr        NOT NULL,
    new_origin     bigint,
    started_at     timestamptz NOT NULL,
    ended_at       timestamptz,
    incident_id    text        REFERENCES incidents.incidents (id),
    baseline_peers integer,
    visible_peers  integer,
    rpki           text,
    warming_up     boolean     NOT NULL DEFAULT false
);
CREATE INDEX anomalies_open ON incidents.anomalies (asn) WHERE ended_at IS NULL;
CREATE INDEX anomalies_incident ON incidents.anomalies (incident_id);

GRANT USAGE ON SCHEMA incidents TO correlator;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA incidents TO correlator;

-- +goose Down
DROP SCHEMA incidents CASCADE;
