"""Transactional reading storage and persistent replay detection."""

from contextlib import closing
import sqlite3

from .security import Rejected, WINDOW_SECONDS


class Store:
    def __init__(self, path):
        self.path = str(path)
        with closing(self.connect()) as db, db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS nonces (
                    device TEXT NOT NULL, nonce TEXT NOT NULL, stamp INTEGER NOT NULL,
                    PRIMARY KEY (device, nonce)
                );
                CREATE TABLE IF NOT EXISTS readings (
                    id INTEGER PRIMARY KEY, device TEXT NOT NULL,
                    received_at INTEGER NOT NULL, temperature_c REAL NOT NULL,
                    humidity_pct REAL NOT NULL, battery_v REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS readings_device ON readings(device, id);
                CREATE INDEX IF NOT EXISTS nonce_expiry ON nonces(stamp);
            """)

    def connect(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        return db

    def accept(self, device, nonce, stamp, now, reading=None):
        """Consume a nonce and read/write data in one serialized transaction."""
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            # Future-dated requests remain protected for their entire acceptance window.
            db.execute("DELETE FROM nonces WHERE stamp < ?", (now - WINDOW_SECONDS,))
            try:
                db.execute("INSERT INTO nonces VALUES (?, ?, ?)", (device, nonce, stamp))
            except sqlite3.IntegrityError:
                raise Rejected(409, "Request already accepted") from None
            if reading is not None:
                cursor = db.execute(
                    "INSERT INTO readings(device, received_at, temperature_c, humidity_pct, battery_v) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (device, now, reading["temperature_c"], reading["humidity_pct"], reading["battery_v"]),
                )
                return {"id": cursor.lastrowid, "device_id": device, "accepted": True}
            rows = db.execute(
                "SELECT id, device AS device_id, received_at, temperature_c, humidity_pct, battery_v "
                "FROM readings WHERE device = ? ORDER BY id DESC LIMIT 100", (device,),
            ).fetchall()
            return {"device_id": device, "readings": [dict(row) for row in rows]}
