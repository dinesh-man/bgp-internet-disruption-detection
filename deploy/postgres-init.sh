#!/bin/sh
# Runs once, when the PostgreSQL volume is first initialised. It creates only the
# logins and databases; schemas, tables and grants come from migrations/, applied
# by the migrate job on every deployment.
#
#   migrator         owns the databases and applies migrations (the only role with DDL rights)
#   refdata          refdata job: reads and writes rows in schema "refdata"
#   refdata_reader   group role with read-only access to "refdata"
#   normalizer       normalizer: member of refdata_reader
#
# bgp_test mirrors bgp so integration tests never touch local data.
set -eu

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v migrator_pw="$MIGRATOR_DB_PASSWORD" \
  -v refdata_pw="$REFDATA_DB_PASSWORD" \
  -v normalizer_pw="$NORMALIZER_DB_PASSWORD" <<'SQL'
CREATE ROLE migrator LOGIN PASSWORD :'migrator_pw';
CREATE ROLE refdata LOGIN PASSWORD :'refdata_pw';
CREATE ROLE refdata_reader NOLOGIN;
CREATE ROLE normalizer LOGIN PASSWORD :'normalizer_pw' IN ROLE refdata_reader;

ALTER DATABASE bgp OWNER TO migrator;
CREATE DATABASE bgp_test OWNER migrator;

REVOKE ALL ON DATABASE bgp FROM PUBLIC;
REVOKE ALL ON DATABASE bgp_test FROM PUBLIC;
GRANT CONNECT ON DATABASE bgp, bgp_test TO refdata, refdata_reader;
SQL
