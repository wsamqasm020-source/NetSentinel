import sqlite3, os
DB_PATH = os.environ.get("NS_DB", os.path.join(os.path.dirname(__file__), "netsentinel.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS connections(
  id TEXT PRIMARY KEY, agent_id TEXT, src_ip TEXT, src_port INTEGER,
  dst_ip TEXT, dst_port INTEGER, protocol TEXT, status TEXT,
  pid INTEGER, process_name TEXT, process_path TEXT,
  first_seen TEXT, last_seen TEXT, duration REAL DEFAULT 0,
  bytes_sent INTEGER DEFAULT 0, bytes_recv INTEGER DEFAULT 0,
  risk_level TEXT DEFAULT 'Normal', score INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS ix_c_dst ON connections(dst_ip, first_seen);
CREATE INDEX IF NOT EXISTS ix_c_lvl ON connections(risk_level);
CREATE TABLE IF NOT EXISTS alerts(
  id INTEGER PRIMARY KEY AUTOINCREMENT, connection_id TEXT, alert_type TEXT,
  severity_score INTEGER, reason TEXT, created_at TEXT,
  FOREIGN KEY(connection_id) REFERENCES connections(id));
CREATE TABLE IF NOT EXISTS agent_state(
  agent_id TEXT PRIMARY KEY, state TEXT, last_heartbeat TEXT,
  desired TEXT DEFAULT 'start', hostname TEXT);
CREATE TABLE IF NOT EXISTS network_devices(
  interface_ip TEXT NOT NULL, ip TEXT NOT NULL, mac TEXT NOT NULL, state TEXT NOT NULL,
  interface_alias TEXT NOT NULL DEFAULT '', hostname TEXT NOT NULL DEFAULT '',
  first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, present INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY(interface_ip, ip, mac));
CREATE INDEX IF NOT EXISTS ix_network_devices_present ON network_devices(present, interface_ip);
CREATE TABLE IF NOT EXISTS network_scan_state(
  id INTEGER PRIMARY KEY CHECK(id=1), available INTEGER NOT NULL DEFAULT 0,
  interfaces_json TEXT NOT NULL DEFAULT '[]', last_scan TEXT, device_count INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS traffic_samples(
  id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id TEXT NOT NULL, sampled_at TEXT NOT NULL,
  bytes_sent INTEGER NOT NULL DEFAULT 0, bytes_recv INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS ix_traffic_sampled_at ON traffic_samples(sampled_at);
"""

def get_db():
    db = sqlite3.connect(DB_PATH, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA foreign_keys=ON")
    return db

def init_db():
    db = get_db()
    try:
        db.executescript(SCHEMA)
        columns = {row["name"] for row in db.execute("PRAGMA table_info(network_devices)")}
        if "hostname" not in columns:
            db.execute("ALTER TABLE network_devices ADD COLUMN hostname TEXT NOT NULL DEFAULT ''")
        db.commit()
    finally:
        db.close()
