"""Alert history in SQLite (stdlib only), so alerts survive a server restart and can be exported.

One row per destination window: the key is (window_start_iso, dst_ip), so a capture replayed twice is
stored once. event_id is not the key, because its counter restarts with the process.
"""
import json
import sqlite3
import threading


class History:
    def __init__(self, path):
        self.db = sqlite3.connect(str(path), check_same_thread=False)   # written by the detector thread, read by the server
        self.lock = threading.Lock()
        with self.lock, self.db:
            self.db.execute("PRAGMA journal_mode=WAL")                  # cheap commits: the detector thread waits on add()
            self.db.execute("PRAGMA synchronous=NORMAL")
            self.db.execute("CREATE TABLE IF NOT EXISTS alerts (window_start_iso TEXT, dst_ip TEXT, timestamp_iso TEXT,"
                            " payload TEXT, PRIMARY KEY (window_start_iso, dst_ip))")

    def add(self, event):
        with self.lock, self.db:
            self.db.execute("INSERT OR IGNORE INTO alerts VALUES (?, ?, ?, ?)",
                            (event["window_start_iso"], event["dst_ip"], event["timestamp_iso"], json.dumps(event)))

    def since(self, since=""):
        """Alerts after `since` (same ISO format as timestamp_iso), oldest first."""
        with self.lock:
            rows = self.db.execute("SELECT payload FROM alerts WHERE timestamp_iso > ? ORDER BY timestamp_iso, rowid",
                                   (since,)).fetchall()
        return [json.loads(r[0]) for r in rows]

    def latest(self, n):
        """The newest n alerts, oldest first."""
        with self.lock:
            rows = self.db.execute("SELECT payload FROM alerts ORDER BY timestamp_iso DESC, rowid DESC LIMIT ?",
                                   (n,)).fetchall()
        return [json.loads(r[0]) for r in reversed(rows)]

    def close(self):
        with self.lock:
            self.db.close()
