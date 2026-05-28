from flask import Flask, request, jsonify
import sqlite3
import hmac
import hashlib
import time
import os
from pathlib import Path
from functools import wraps

# ============== КОНФИГ ==============
# ВСТАВЬ СВОЙ СЕКРЕТ, КОТОРЫЙ СГЕНЕРИРОВАЛ
SHARED_SECRET = "610ea06fa2c107303bb77c4d9b8f860b0c7e8f9898ff4bca547ff27395fe2af7"

# Админ-токен (тоже сгенерируй через secrets.token_hex(32))
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "db05f827f148adfb2ce0f75f9598192125426c727749318922467915f885aba1")

DB_PATH = Path("/tmp/keys.db")
NONCE_TTL = 300

app = Flask(__name__)


# ============== БАЗА ДАННЫХ ==============
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS keys (
        key TEXT PRIMARY KEY,
        hwid TEXT,
        created_at INTEGER NOT NULL,
        expires_at INTEGER,
        activated_at INTEGER,
        used_count INTEGER DEFAULT 0,
        max_uses INTEGER DEFAULT 0,
        banned INTEGER DEFAULT 0,
        note TEXT
    );
    CREATE TABLE IF NOT EXISTS nonces (
        nonce TEXT PRIMARY KEY,
        created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_nonces_time ON nonces(created_at);
    """)
    conn.commit()
    conn.close()


init_db()


# ============== ХЕЛПЕРЫ ==============
def verify_signature(key, nonce, signature):
    expected = hmac.new(
        SHARED_SECRET.encode(),
        f"{key}:{nonce}".encode(),
        hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(expected, signature)


def cleanup_old_nonces():
    conn = get_db()
    try:
        conn.execute("DELETE FROM nonces WHERE created_at <?", (int(time.time()) - NONCE_TTL,))
        conn.commit()
    finally:
        conn.close()


def admin_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        token = request.headers.get("X-Admin-Token", "")
        if not hmac.compare_digest(token, ADMIN_TOKEN):
            return jsonify({"status": "error", "error": "forbidden"}), 403
        return f(*args, **kwargs)

    return wrapper


# ============== КЛИЕНТСКИЕ ENDPOINTS ==============
@app.route("/validate_key", methods=["POST"])
def validate_key():
    conn = None
    try:
        data = request.get_json(force=True, silent=True) or {}
        key = (data.get("key") or "").strip().upper()
        nonce = (data.get("nonce") or "").strip()
        signature = (data.get("signature") or "").strip()
        hwid = (data.get("hwid") or "").strip()

        if not key or not nonce or not signature:
            return jsonify({"status": "error", "error": "missing_fields"}), 400

        if not verify_signature(key, nonce, signature):
            return jsonify({"status": "error", "error": "bad_signature"}), 401

        cleanup_old_nonces()
        conn = get_db()

        row = conn.execute("SELECT 1 FROM nonces WHERE nonce = ?", (nonce,)).fetchone()
        if row:
            return jsonify({"status": "error", "error": "replay"}), 401

        conn.execute("INSERT INTO nonces (nonce, created_at) VALUES (?, ?)",
                     (nonce, int(time.time())))
        conn.commit()

        row = conn.execute("SELECT * FROM keys WHERE key = ?", (key,)).fetchone()
        if not row:
            return jsonify({"status": "error", "error": "key_not_found"}), 404

        if row["banned"]:
            return jsonify({"status": "error", "error": "banned"}), 403

        now = int(time.time())
        if row["expires_at"] and row["expires_at"] < now:
            return jsonify({"status": "error", "error": "expired"}), 403

        if row["max_uses"] > 0 and row["used_count"] >= row["max_uses"]:
            return jsonify({"status": "error", "error": "uses_exhausted"}), 403

        if hwid:
            if row["hwid"] and row["hwid"] != hwid:
                return jsonify({"status": "error", "error": "hwid_mismatch"}), 403
            if not row["hwid"]:
                conn.execute("UPDATE keys SET hwid = ?, activated_at = ? WHERE key = ?",
                             (hwid, now, key))

        conn.execute("UPDATE keys SET used_count = used_count + 1 WHERE key = ?", (key,))
        conn.commit()

        return jsonify({"status": "ok"}), 200

    except Exception as e:
        return jsonify({"status": "error", "error": "server_error"}), 500
    finally:
        if conn:
            conn.close()


@app.route("/", methods=["GET"])
def index():
    return jsonify({"service": "meowboro-keys", "status": "online"})


# ============== АДМИН ENDPOINTS ==============
@app.route("/admin/add_key", methods=["POST"])
@admin_required
def admin_add_key():
    data = request.get_json(force=True, silent=True) or {}
    key = (data.get("key") or "").strip().upper()
    expires_in = int(data.get("expires_in", 0))
    max_uses = int(data.get("max_uses", 0))
    note = data.get("note", "")

    if not key:
        return jsonify({"status": "error", "error": "missing_key"}), 400

    now = int(time.time())
    expires_at = now + expires_in if expires_in > 0 else None

    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO keys (key, created_at, expires_at, max_uses, note) VALUES (?, ?, ?, ?, ?)",
            (key, now, expires_at, max_uses, note)
        )
        conn.commit()
        return jsonify({"status": "ok", "key": key})
    except sqlite3.IntegrityError:
        return jsonify({"status": "error", "error": "already_exists"}), 409
    finally:
        conn.close()


@app.route("/admin/list_keys", methods=["GET"])
@admin_required
def admin_list_keys():
    conn = get_db()
    try:
        rows = conn.execute("SELECT * FROM keys ORDER BY created_at DESC").fetchall()
        return jsonify([dict(r) for r in rows])
    finally:
        conn.close()


@app.route("/admin/ban_key", methods=["POST"])
@admin_required
def admin_ban_key():
    data = request.get_json(force=True, silent=True) or {}
    key = (data.get("key") or "").strip().upper()
    conn = get_db()
    try:
        conn.execute("UPDATE keys SET banned = 1 WHERE key = ?", (key,))
        conn.commit()
        return jsonify({"status": "ok"})
    finally:
        conn.close()


@app.route("/admin/unban_key", methods=["POST"])
@admin_required
def admin_unban_key():
    data = request.get_json(force=True, silent=True) or {}
    key = (data.get("key") or "").strip().upper()
    conn = get_db()
    try:
        conn.execute("UPDATE keys SET banned = 0, hwid = NULL WHERE key = ?", (key,))
        conn.commit()
        return jsonify({"status": "ok"})
    finally:
        conn.close()


@app.route("/admin/delete_key", methods=["POST"])
@admin_required
def admin_delete_key():
    data = request.get_json(force=True, silent=True) or {}
    key = (data.get("key") or "").strip().upper()
    conn = get_db()
    try:
        conn.execute("DELETE FROM keys WHERE key = ?", (key,))
        conn.commit()
        return jsonify({"status": "ok"})
    finally:
        conn.close()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)