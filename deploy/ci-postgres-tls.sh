#!/usr/bin/env bash
# Disposable CI PostgreSQL service only. Generates a one-day test certificate.
set -euo pipefail
: "${CI_PG_CONTAINER:?missing disposable CI service id}"
: "${PGPASSWORD:?missing ephemeral test password}"
root="$RUNNER_TEMP/agenttrust-ci-tls"
mkdir -p "$root"
chmod 700 "$root"
openssl req -x509 -newkey rsa:2048 -sha256 -days 1 -nodes \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -keyout "$root/server.key" -out "$root/server.crt"
docker cp "$root/server.key" "$CI_PG_CONTAINER:/var/lib/postgresql/data/server.key"
docker cp "$root/server.crt" "$CI_PG_CONTAINER:/var/lib/postgresql/data/server.crt"
docker exec -u root "$CI_PG_CONTAINER" sh -c 'chown postgres:postgres "$PGDATA/server.key" "$PGDATA/server.crt"; chmod 600 "$PGDATA/server.key"; chmod 644 "$PGDATA/server.crt"'
psql -v ON_ERROR_STOP=1 -h localhost -U postgres -d agenttrust -c "ALTER SYSTEM SET ssl = 'on';"
psql -v ON_ERROR_STOP=1 -h localhost -U postgres -d agenttrust -c "SELECT pg_reload_conf();"
for i in $(seq 1 20); do
    if psql "host=localhost dbname=agenttrust user=postgres sslmode=verify-full sslrootcert=$root/server.crt" -Atc "SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()" | grep -qx t; then
        printf 'AT_TEST_PRODUCTION_DSN=postgresql://ci_runner:ci_runtime@localhost/agenttrust?sslrootcert=%s/server.crt\n' "$root" >> "$GITHUB_ENV"
        exit 0
    fi
    sleep 1
done
echo "test PostgreSQL TLS did not start" >&2
exit 1
