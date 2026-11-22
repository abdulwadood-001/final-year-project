#!/bin/sh
# ═══════════════════════════════════════════════════════════════════════════
#  HoneyBot-IoT — schema and least-privilege database roles (one-shot `db-init` service)
#
#  v0.7 gave every container, including the attacker-facing honeypots, the database
#  SUPERUSER. A compromised honeypot could then read all evidence, delete it, or run
#  programs inside the database container (COPY … TO PROGRAM). v1.0 uses three roles:
#
#    $POSTGRES_USER     owner      db-init and backup only
#    honeybot_app       API/intel  read and write rows, no DDL, not superuser
#    honeybot_ingest    honeypots  INSERT events/sessions/captures, and close their
#                                  session rows. Cannot read or delete any evidence.
#
#  Idempotent: runs on every `docker compose up`, also upgrades an existing database.
# ═══════════════════════════════════════════════════════════════════════════
set -eu
export PGPASSWORD="${POSTGRES_PASSWORD:?POSTGRES_PASSWORD not set}"
: "${DB_APP_PASSWORD:?DB_APP_PASSWORD not set}"
: "${DB_INGEST_PASSWORD:?DB_INGEST_PASSWORD not set}"
: "${POSTGRES_DB:?}" "${POSTGRES_USER:?}"

PSQL="psql -v ON_ERROR_STOP=1 -q -h ${PGHOST:-db} -U $POSTGRES_USER -d $POSTGRES_DB"

$PSQL -f "${SCHEMA_FILE:-/deploy/init.sql}" >/dev/null 2>&1 || { echo "[db-init] schema failed"; $PSQL -f "${SCHEMA_FILE:-/deploy/init.sql}" | tail -5; exit 1; }

# psql variables are passed on stdin/:'var' so passwords are quoted correctly and never
# appear inside a SQL string built by the shell
$PSQL -v app_pw="$DB_APP_PASSWORD" -v ingest_pw="$DB_INGEST_PASSWORD" -v db="$POSTGRES_DB" <<'SQL'
SELECT 'CREATE ROLE honeybot_app LOGIN'    WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'honeybot_app')    \gexec
SELECT 'CREATE ROLE honeybot_ingest LOGIN' WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'honeybot_ingest') \gexec
ALTER ROLE honeybot_app    NOSUPERUSER NOCREATEDB NOCREATEROLE CONNECTION LIMIT 80  PASSWORD :'app_pw';
ALTER ROLE honeybot_ingest NOSUPERUSER NOCREATEDB NOCREATEROLE CONNECTION LIMIT 100 PASSWORD :'ingest_pw';

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON DATABASE :"db" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"db" TO honeybot_app, honeybot_ingest;
GRANT USAGE ON SCHEMA public TO honeybot_app, honeybot_ingest;

-- API + intel engine
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO honeybot_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO honeybot_app;

-- honeypots: start clean, then write-only
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM honeybot_ingest;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM honeybot_ingest;
GRANT INSERT ON sessions, events, file_captures TO honeybot_ingest;
GRANT USAGE ON SEQUENCE events_id_seq, file_captures_id_seq TO honeybot_ingest;
-- closing a session needs the key column (WHERE session_id = …) and these fields only
GRANT SELECT (session_id) ON sessions TO honeybot_ingest;
GRANT UPDATE (ended_at, auth_attempts, login_success, username, commands, client_version, device)
      ON sessions TO honeybot_ingest;
SQL
echo "[db-init] schema and roles up to date (honeybot_app, honeybot_ingest)"
