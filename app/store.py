"""Persistência dos utilizadores em SQLite (uma linha por utilizador, JSON)."""

from __future__ import annotations

import json
import sqlite3
import threading


class SqliteUserStore:
    def __init__(self, path: str = "mfa.db"):
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        with self._lock:
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, data TEXT NOT NULL)")
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS groups (id TEXT PRIMARY KEY, data TEXT NOT NULL)")
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS nas (ip TEXT PRIMARY KEY, data TEXT NOT NULL)")
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "ts TEXT NOT NULL, kind TEXT NOT NULL, result TEXT NOT NULL, "
                "username TEXT, source TEXT, detail TEXT)")
            self._conn.commit()

    # ---------- registo de eventos ----------
    EVENT_RETENTION = 20000

    def add_event(self, row: dict) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO events (ts, kind, result, username, source, detail) VALUES (?, ?, ?, ?, ?, ?)",
                (row["ts"], row["kind"], row["result"], row.get("username"),
                 row.get("source"), row.get("detail")))
            # manter só os eventos mais recentes
            self._conn.execute(
                "DELETE FROM events WHERE id <= (SELECT MAX(id) FROM events) - ?",
                (self.EVENT_RETENTION,))
            self._conn.commit()

    def load_events(self, limit: int = 100, result: str | None = None,
                    kind: str | None = None, since: str | None = None) -> list[dict]:
        sql = "SELECT ts, kind, result, username, source, detail FROM events"
        where, args = [], []
        if since:
            where.append("ts >= ?")
            args.append(since)
        if result:
            where.append("result = ?")
            args.append(result)
        if kind:
            where.append("kind = ?")
            args.append(kind)
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(int(limit))
        with self._lock:
            rows = self._conn.execute(sql, args).fetchall()
        return [dict(zip(("ts", "kind", "result", "username", "source", "detail"), r)) for r in rows]

    # ---------- aplicações (equipamentos RADIUS) ----------
    def load_nas(self) -> list[dict]:
        with self._lock:
            rows = self._conn.execute("SELECT data FROM nas").fetchall()
        return [json.loads(r[0]) for r in rows]

    def save_nas(self, ip: str, data: dict) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO nas (ip, data) VALUES (?, ?) "
                "ON CONFLICT(ip) DO UPDATE SET data = excluded.data",
                (ip, json.dumps(data)))
            self._conn.commit()

    def delete_nas(self, ip: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM nas WHERE ip = ?", (ip,))
            self._conn.commit()

    # ---------- políticas ----------
    def load_settings(self) -> dict:
        with self._lock:
            rows = self._conn.execute("SELECT key, value FROM settings").fetchall()
        return {k: json.loads(v) for k, v in rows}

    def save_setting(self, key: str, value) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, json.dumps(value)))
            self._conn.commit()

    # ---------- grupos ----------
    def load_groups(self) -> list[dict]:
        with self._lock:
            rows = self._conn.execute("SELECT data FROM groups").fetchall()
        return [json.loads(r[0]) for r in rows]

    def save_group(self, group_id: str, data: dict) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO groups (id, data) VALUES (?, ?) "
                "ON CONFLICT(id) DO UPDATE SET data = excluded.data",
                (group_id, json.dumps(data)))
            self._conn.commit()

    def delete_group(self, group_id: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM groups WHERE id = ?", (group_id,))
            self._conn.commit()

    def load_all(self) -> list[dict]:
        with self._lock:
            rows = self._conn.execute("SELECT data FROM users").fetchall()
        return [json.loads(r[0]) for r in rows]

    def save(self, user_id: str, data: dict) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO users (id, data) VALUES (?, ?) "
                "ON CONFLICT(id) DO UPDATE SET data = excluded.data",
                (user_id, json.dumps(data)))
            self._conn.commit()

    def delete(self, user_id: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()
