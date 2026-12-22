CREATE TABLE IF NOT EXISTS records(
    id INTEGER PRIMARY KEY,
    ts_ms INTEGER NOT NULL,
    gate TEXT NOT NULL,
    channel TEXT,
    severity TEXT NOT NULL,
    summary TEXT NOT NULL,
    artifact TEXT
);
CREATE INDEX IF NOT EXISTS idx_records_gate_ts ON records(gate, ts_ms);

CREATE TABLE IF NOT EXISTS observations(
    id INTEGER PRIMARY KEY,
    ts_ms INTEGER NOT NULL,
    kind TEXT NOT NULL,
    detail TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS counters(
    "key" TEXT NOT NULL,
    ts_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_counters_key_ts ON counters("key", ts_ms);

CREATE TABLE IF NOT EXISTS todos(
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    state TEXT NOT NULL,
    owner TEXT,
    updated_ms INTEGER NOT NULL,
    detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_todos_state ON todos(state);

CREATE TABLE IF NOT EXISTS memory(
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    tags TEXT,
    source TEXT,
    created_ms INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_memory_kind ON memory(kind);
