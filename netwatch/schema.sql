-- NetWatch SQLite schema (schema version 1)
-- Owner: Muhammad Abdullah Khan (24P-0735)
--
-- Design:
--   scans          one row per scan job (running / completed / failed)
--   devices        de-duplicated inventory: one row per IP ever seen "up"
--   scan_hosts     snapshot: which devices were up in a given scan, with details at that time
--   scan_ports     snapshot: ports/services found on a host in a given scan
--   approved_ranges  instructor-approved CIDR ranges; scans outside these are refused
--
-- All timestamps are ISO-8601 UTC strings, e.g. 2026-11-29T14:05:00Z
-- (they sort correctly as text).

CREATE TABLE IF NOT EXISTS approved_ranges (
    id          INTEGER PRIMARY KEY,
    cidr        TEXT    NOT NULL UNIQUE,
    label       TEXT,
    created_at  TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    id           INTEGER PRIMARY KEY,
    target       TEXT    NOT NULL,                 -- normalized IP or CIDR, e.g. 192.168.10.0/24
    profile      TEXT    NOT NULL DEFAULT 'imported', -- discovery | quick | service | imported
    nmap_args    TEXT,
    status       TEXT    NOT NULL CHECK (status IN ('running', 'completed', 'failed')),
    started_at   TEXT    NOT NULL,
    finished_at  TEXT,
    hosts_up     INTEGER NOT NULL DEFAULT 0,
    open_ports   INTEGER NOT NULL DEFAULT 0,
    error        TEXT
);
CREATE INDEX IF NOT EXISTS idx_scans_target_profile ON scans (target, profile, started_at);
CREATE INDEX IF NOT EXISTS idx_scans_started ON scans (started_at);

CREATE TABLE IF NOT EXISTS devices (
    id            INTEGER PRIMARY KEY,
    ip            TEXT    NOT NULL UNIQUE,
    mac           TEXT,
    vendor        TEXT,
    hostname      TEXT,
    first_seen    TEXT    NOT NULL,
    last_seen     TEXT    NOT NULL,
    last_scan_id  INTEGER REFERENCES scans (id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS scan_hosts (
    id         INTEGER PRIMARY KEY,
    scan_id    INTEGER NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    device_id  INTEGER NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    status     TEXT    NOT NULL,
    hostname   TEXT,
    mac        TEXT,
    vendor     TEXT,
    os_guess   TEXT,
    UNIQUE (scan_id, device_id)
);
CREATE INDEX IF NOT EXISTS idx_scan_hosts_device ON scan_hosts (device_id);

CREATE TABLE IF NOT EXISTS scan_ports (
    id            INTEGER PRIMARY KEY,
    scan_host_id  INTEGER NOT NULL REFERENCES scan_hosts (id) ON DELETE CASCADE,
    port          INTEGER NOT NULL CHECK (port BETWEEN 0 AND 65535),
    protocol      TEXT    NOT NULL,
    state         TEXT    NOT NULL,              -- open | closed | filtered | open|filtered ...
    service       TEXT,
    product       TEXT,
    version       TEXT,
    extra_info    TEXT,
    UNIQUE (scan_host_id, port, protocol)
);
