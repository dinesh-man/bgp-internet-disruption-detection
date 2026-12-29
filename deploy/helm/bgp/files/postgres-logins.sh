#!/bin/sh
# Creates the database logins and databases, and keeps their passwords in sync with
# the environment. Idempotent: it runs as the one-shot db-logins service on every
# `make up`, before migrations, so adding a login never requires recreating the
# database. Schemas, tables and grants come from migrations/ (the migrate job).
# In production, logins are provisioned by the infrastructure instead.
#
#   migrator         owns the databases and applies migrations (the only role with DDL rights)
#   refdata          refdata job: reads and writes rows in schema "refdata"
#   refdata_reader   group role with read-only access to "refdata"
#   normalizer       normalizer: member of refdata_reader
#   detector         detector: reads and writes its checkpoints in schema "detector"
#   correlator       correlator: writes incidents in schema "incidents"; member of refdata_reader
#   api              api: reads incidents (read-only)
#   keycloak         identity provider: owns its own database "keycloak" (not bgp)
#
# bgp_test mirrors bgp so integration tests never touch local data; bgp_replay
# holds the results of historical replays (make replay), separate from live data.
# Connection settings come from PGHOST, PGUSER, PGPASSWORD and PGDATABASE.
set -eu

psql -v ON_ERROR_STOP=1 \
  -v migrator_pw="$MIGRATOR_DB_PASSWORD" \
  -v refdata_pw="$REFDATA_DB_PASSWORD" \
  -v normalizer_pw="$NORMALIZER_DB_PASSWORD" \
  -v detector_pw="$DETECTOR_DB_PASSWORD" \
  -v correlator_pw="$CORRELATOR_DB_PASSWORD" \
  -v api_pw="$API_DB_PASSWORD" \
  -v keycloak_pw="$KEYCLOAK_DB_PASSWORD" <<'SQL'
SELECT format('CREATE ROLE %I NOLOGIN', r) FROM unnest(ARRAY['migrator', 'refdata', 'refdata_reader', 'normalizer', 'detector', 'correlator', 'api', 'keycloak']) AS r
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = r) \gexec

ALTER ROLE migrator LOGIN PASSWORD :'migrator_pw';
ALTER ROLE refdata LOGIN PASSWORD :'refdata_pw';
ALTER ROLE normalizer LOGIN PASSWORD :'normalizer_pw';
ALTER ROLE detector LOGIN PASSWORD :'detector_pw';
ALTER ROLE correlator LOGIN PASSWORD :'correlator_pw';
ALTER ROLE api LOGIN PASSWORD :'api_pw';
ALTER ROLE keycloak LOGIN PASSWORD :'keycloak_pw';
GRANT refdata_reader TO normalizer, correlator;

ALTER DATABASE bgp OWNER TO migrator;
SELECT 'CREATE DATABASE bgp_test OWNER migrator' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'bgp_test') \gexec
SELECT 'CREATE DATABASE bgp_replay OWNER migrator' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'bgp_replay') \gexec
-- Keycloak manages its own schema in its own database.
SELECT 'CREATE DATABASE keycloak OWNER keycloak' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'keycloak') \gexec

REVOKE ALL ON DATABASE bgp FROM PUBLIC;
REVOKE ALL ON DATABASE bgp_test FROM PUBLIC;
REVOKE ALL ON DATABASE bgp_replay FROM PUBLIC;
REVOKE ALL ON DATABASE keycloak FROM PUBLIC;
GRANT CONNECT ON DATABASE bgp, bgp_test, bgp_replay TO refdata, refdata_reader, detector, correlator, api;
SQL
