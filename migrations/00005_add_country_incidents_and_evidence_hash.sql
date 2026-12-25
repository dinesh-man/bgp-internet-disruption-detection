-- +goose Up

-- Country incidents: several networks registered in one country losing visibility
-- at about the same time. They have no single network, so asn is NULL for them only.
ALTER TABLE incidents.incidents ALTER COLUMN asn DROP NOT NULL;
ALTER TABLE incidents.incidents DROP CONSTRAINT incidents_kind_check;
ALTER TABLE incidents.incidents ADD CONSTRAINT incidents_kind_check
    CHECK (kind IN ('visibility_loss', 'possible_hijack', 'country_visibility_loss'));
ALTER TABLE incidents.incidents ADD CONSTRAINT incidents_scope_check
    CHECK ((kind = 'country_visibility_loss') = (asn IS NULL));
ALTER TABLE incidents.incidents ADD COLUMN networks integer;      -- country incidents: member networks
-- SHA-256 of the incident's evidence document in MongoDB (same value stored there),
-- so a report can be checked against its evidence and reproduced by replay.
ALTER TABLE incidents.incidents ADD COLUMN evidence_hash text;

-- Why an anomaly ended: recovered, or still unchanged after a day and confirmed by
-- the newest snapshot (new_normal).
ALTER TABLE incidents.anomalies ADD COLUMN resolution text;

-- Network incidents that make up a country incident.
CREATE TABLE incidents.country_members (
    country_incident_id text NOT NULL REFERENCES incidents.incidents (id) ON DELETE CASCADE,
    incident_id         text NOT NULL REFERENCES incidents.incidents (id),
    PRIMARY KEY (country_incident_id, incident_id)
);
GRANT SELECT, INSERT, UPDATE, DELETE ON incidents.country_members TO correlator;

-- +goose Down
DROP TABLE incidents.country_members;
ALTER TABLE incidents.anomalies DROP COLUMN resolution;
DELETE FROM incidents.incidents WHERE kind = 'country_visibility_loss';
ALTER TABLE incidents.incidents DROP COLUMN evidence_hash;
ALTER TABLE incidents.incidents DROP COLUMN networks;
ALTER TABLE incidents.incidents DROP CONSTRAINT incidents_scope_check;
ALTER TABLE incidents.incidents DROP CONSTRAINT incidents_kind_check;
ALTER TABLE incidents.incidents ADD CONSTRAINT incidents_kind_check CHECK (kind IN ('visibility_loss', 'possible_hijack'));
ALTER TABLE incidents.incidents ALTER COLUMN asn SET NOT NULL;
