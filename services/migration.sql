BEGIN;
CREATE TABLE IF NOT EXISTS users (
 id uuid PRIMARY KEY, name text NOT NULL UNIQUE, token_hash text NOT NULL UNIQUE,
 enabled boolean NOT NULL DEFAULT true, admin boolean NOT NULL DEFAULT false,
 domains text[] NOT NULL DEFAULT '{}', created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS bandwidth_policies (
 user_id uuid PRIMARY KEY REFERENCES users, bytes_per_second integer NOT NULL CHECK(bytes_per_second BETWEEN 65536 AND 1000000000),
 disk_quota bigint NOT NULL DEFAULT 21474836480 CHECK(disk_quota >= 5368709120)
);
CREATE TABLE IF NOT EXISTS proxy_nodes (
 port int PRIMARY KEY CHECK(port BETWEEN 1024 AND 65535), enabled boolean NOT NULL DEFAULT true
);
CREATE TABLE IF NOT EXISTS proxy_health (
 port int PRIMARY KEY REFERENCES proxy_nodes, latency_ms real NOT NULL, mbps real NOT NULL DEFAULT 0,
 successes bigint NOT NULL DEFAULT 0, failures bigint NOT NULL DEFAULT 0,
 consecutive int NOT NULL DEFAULT 0, cooldown timestamptz, updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS download_jobs (
 id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES users, encrypted_url text NOT NULL,
 fingerprint text NOT NULL, origin_hash text NOT NULL, expected text, rate integer NOT NULL,
 priority text NOT NULL CHECK(priority IN ('high','normal','low')),
 status text NOT NULL CHECK(status IN ('QUEUED','DOWNLOADING','PAUSING','CANCELLING','PAUSED','FAILED','CANCELLED','COMPLETED')),
 generation int NOT NULL DEFAULT 0, progress jsonb NOT NULL DEFAULT '{}',
 created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS active_transfer ON download_jobs(user_id,fingerprint)
 WHERE status IN ('QUEUED','DOWNLOADING');
ALTER TABLE download_jobs ADD COLUMN IF NOT EXISTS pending_digest text;
CREATE UNIQUE INDEX IF NOT EXISTS one_per_owner ON download_jobs(user_id)
 WHERE status IN ('DOWNLOADING','PAUSING','CANCELLING');
CREATE UNIQUE INDEX IF NOT EXISTS one_per_origin ON download_jobs(origin_hash)
 WHERE status IN ('DOWNLOADING','PAUSING','CANCELLING');
CREATE INDEX IF NOT EXISTS dispatch_order ON download_jobs(status,priority,created_at);
CREATE TABLE IF NOT EXISTS download_segments (
 job_id uuid REFERENCES download_jobs, slot int CHECK(slot BETWEEN 0 AND 63),
 start_byte bigint NOT NULL, end_byte bigint NOT NULL, state text NOT NULL, digest text,
 PRIMARY KEY(job_id,slot)
);
CREATE TABLE IF NOT EXISTS download_files (
 job_id uuid PRIMARY KEY REFERENCES download_jobs, digest text NOT NULL, size bigint NOT NULL
);
CREATE TABLE IF NOT EXISTS cache_entries (
 job_id uuid PRIMARY KEY REFERENCES download_files, validator text NOT NULL, stored_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS download_events (
 seq bigserial PRIMARY KEY, user_id uuid REFERENCES users, job_id uuid REFERENCES download_jobs,
 event text NOT NULL, details jsonb NOT NULL DEFAULT '{}', created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS event_feed ON download_events(user_id,seq);
CREATE TABLE IF NOT EXISTS system_settings (name text PRIMARY KEY, value text NOT NULL);
INSERT INTO system_settings VALUES ('schema','1') ON CONFLICT DO NOTHING;
COMMIT;
