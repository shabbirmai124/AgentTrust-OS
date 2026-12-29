CREATE TABLE IF NOT EXISTS accounts(
 tenant TEXT PRIMARY KEY, revision BIGINT NOT NULL DEFAULT 1,
 read_rule TEXT NOT NULL DEFAULT 'allow', ticket_rule TEXT NOT NULL DEFAULT 'review',
 export_rule TEXT NOT NULL DEFAULT 'review',
 seq BIGINT NOT NULL DEFAULT 0, head TEXT NOT NULL DEFAULT 'root'
);
CREATE TABLE IF NOT EXISTS identities(
 tenant TEXT NOT NULL REFERENCES accounts(tenant), id TEXT NOT NULL, name TEXT NOT NULL,
 key_digest TEXT NOT NULL, mask INTEGER NOT NULL CHECK(mask BETWEEN 1 AND 7),
 expires BIGINT NOT NULL, active INTEGER NOT NULL DEFAULT 1,
 PRIMARY KEY(tenant,id), UNIQUE(tenant,key_digest)
);
CREATE UNIQUE INDEX IF NOT EXISTS names ON identities(tenant,lower(name));
CREATE TABLE IF NOT EXISTS ledger(
 tenant TEXT NOT NULL REFERENCES accounts(tenant), seq BIGINT NOT NULL,
 request_key TEXT NOT NULL, fingerprint TEXT NOT NULL, payload TEXT NOT NULL, checksum TEXT NOT NULL,
 PRIMARY KEY(tenant,seq), UNIQUE(tenant,request_key)
);
CREATE TABLE IF NOT EXISTS queue(
 tenant TEXT NOT NULL, seq BIGINT NOT NULL,
 PRIMARY KEY(tenant,seq), FOREIGN KEY (tenant,seq) REFERENCES ledger(tenant,seq)
);
