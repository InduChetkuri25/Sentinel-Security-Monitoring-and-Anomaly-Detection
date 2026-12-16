PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS security_logs (
    id INTEGER PRIMARY KEY,
    fingerprint TEXT NOT NULL UNIQUE,
    timestamp TEXT NOT NULL,
    client TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    status INTEGER NOT NULL CHECK(status BETWEEN 100 AND 599),
    duration_ms REAL NOT NULL CHECK(duration_ms >= 0),
    category TEXT NOT NULL CHECK(category IN ('Request', 'Authentication failure', 'Access violation', 'Application error', 'Client error'))
);
CREATE INDEX IF NOT EXISTS logs_timestamp ON security_logs(timestamp);
CREATE INDEX IF NOT EXISTS logs_client_timestamp ON security_logs(client, timestamp);

CREATE TABLE IF NOT EXISTS anomaly_results (
    log_id INTEGER PRIMARY KEY REFERENCES security_logs(id),
    score REAL NOT NULL CHECK(score BETWEEN 0 AND 1),
    is_anomaly INTEGER NOT NULL CHECK(is_anomaly IN (0, 1)),
    features TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS security_alerts (
    id INTEGER PRIMARY KEY,
    log_id INTEGER NOT NULL UNIQUE REFERENCES security_logs(id),
    score INTEGER NOT NULL CHECK(score BETWEEN 0 AND 100),
    severity TEXT NOT NULL CHECK(severity IN ('Low', 'Medium', 'High', 'Critical')),
    rules TEXT NOT NULL,
    reasons TEXT NOT NULL,
    active INTEGER NOT NULL CHECK(active IN (0, 1))
);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY,
    alert_id INTEGER NOT NULL UNIQUE REFERENCES security_alerts(id),
    title TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('Low', 'Medium', 'High', 'Critical')),
    status TEXT NOT NULL CHECK(status IN ('Open', 'Investigating', 'Resolved')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS incidents_status ON incidents(status);

CREATE TABLE IF NOT EXISTS incident_notes (
    id INTEGER PRIMARY KEY,
    incident_id INTEGER NOT NULL REFERENCES incidents(id),
    entry_type TEXT NOT NULL CHECK(entry_type IN ('History', 'Note')),
    body TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS incident_history ON incident_notes(incident_id, id);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY,
    action TEXT NOT NULL,
    details TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS detector_state (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    model BLOB NOT NULL,
    threshold REAL NOT NULL CHECK(threshold BETWEEN 0 AND 1),
    windows INTEGER NOT NULL,
    trained_at TEXT NOT NULL
);
