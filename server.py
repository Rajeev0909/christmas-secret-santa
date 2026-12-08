"""
Christmas Secret Santa — Backend Server
Zero-dependency Python HTTP + SQLite server supporting:
- One shared room link for all participants
- Participants select their own name and draw once (with 4-digit PIN protection)
- Mathematically guaranteed non-repeating, no-self-draw derangement
- Admin dashboard to create rooms, view draw progress, add latecomers, unlock PINs, or reset
"""

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

BASE_DIR = Path(__file__).resolve().parent
INDEX_HTML = BASE_DIR / "index.html"
DB_PATH = Path(os.environ.get("SANTA_DB_PATH", str(BASE_DIR / "santa.db")))
PORT = int(os.environ.get("PORT", "8080"))
HOST = os.environ.get("HOST", "0.0.0.0")

RNG = secrets.SystemRandom()
DB_LOCK = threading.RLock()


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db() -> None:
    with DB_LOCK:
        conn = get_conn()
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS rooms (
                    id TEXT PRIMARY KEY,
                    admin_token TEXT NOT NULL,
                    event_name TEXT NOT NULL,
                    note TEXT NOT NULL DEFAULT '',
                    created_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS participants (
                    id TEXT PRIMARY KEY,
                    room_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    sort_order INTEGER NOT NULL,
                    target_id TEXT NOT NULL,
                    drawn INTEGER NOT NULL DEFAULT 0,
                    drawn_at INTEGER,
                    pin_salt TEXT,
                    pin_hash TEXT,
                    claim_token TEXT,
                    pin_reset INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY (room_id) REFERENCES rooms(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_participants_room
                    ON participants(room_id, sort_order);
                """
            )
            conn.commit()
        finally:
            conn.close()


def hash_pin(pin: str, salt: str) -> str:
    return hashlib.sha256(f"{salt}:{pin}".encode("utf-8")).hexdigest()


def valid_pin(pin: str) -> bool:
    return isinstance(pin, str) and bool(re.fullmatch(r"\d{4}", pin))


def make_room_id() -> str:
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
    return "xmas-" + "".join(RNG.choice(alphabet) for _ in range(6))


def make_cycle_assignments(participant_ids: list[str]) -> dict[str, str]:
    """Return a single-cycle derangement mapping giver_id -> target_id."""
    if len(participant_ids) < 2:
        raise ValueError("Need at least 2 participants")
    shuffled = list(participant_ids)
    RNG.shuffle(shuffled)
    return {
        shuffled[i]: shuffled[(i + 1) % len(shuffled)]
        for i in range(len(shuffled))
    }


def normalize_names(raw_names: list) -> list[str]:
    seen = set()
    cleaned = []
    for item in raw_names:
        if not isinstance(item, str):
            continue
        name = re.sub(r"\s+", " ", item.strip())
        if not name:
            continue
        if len(name) > 40:
            name = name[:40].strip()
        key = name.lower()
        if key not in seen:
            seen.add(key)
            cleaned.append(name)
    return cleaned


def room_public_payload(conn: sqlite3.Connection, room_id: str) -> dict | None:
    room = conn.execute(
        "SELECT id, event_name, note, created_at FROM rooms WHERE id = ?",
        (room_id,),
    ).fetchone()
    if not room:
        return None
    rows = conn.execute(
        """
        SELECT id, name, drawn, pin_reset
        FROM participants
        WHERE room_id = ?
        ORDER BY sort_order ASC
        """,
        (room_id,),
    ).fetchall()
    participants = [
        {
            "id": r["id"],
            "name": r["name"],
            "drawn": bool(r["drawn"]),
            "pinReset": bool(r["pin_reset"]),
        }
        for r in rows
    ]
    drawn_count = sum(1 for p in participants if p["drawn"])
    return {
        "roomId": room["id"],
        "eventName": room["event_name"],
        "note": room["note"],
        "participants": participants,
        "drawnCount": drawn_count,
        "totalCount": len(participants),
    }


def verify_admin(conn: sqlite3.Connection, room_id: str, token: str) -> sqlite3.Row | None:
    if not token:
        return None
    room = conn.execute(
        "SELECT id, admin_token, event_name, note, created_at FROM rooms WHERE id = ?",
        (room_id,),
    ).fetchone()
    if not room:
        return None
    if not hmac.compare_digest(room["admin_token"], token):
        return None
    return room


class SantaHandler(BaseHTTPRequestHandler):
    server_version = "ChristmasSanta/1.0"

    def log_message(self, format: str, *args) -> None:
        # Keep logs concise
        print(f"[{self.address_string()}] {format % args}")

    def send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def send_file(self, path: Path, content_type: str) -> None:
        if not path.is_file():
            self.send_error(HTTPStatus.NOT_FOUND, "File not found")
            return
        data = path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(data)

    def read_json_body(self) -> dict | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if length <= 0 or length > 65536:
            return None
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        return data if isinstance(data, dict) else None

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/" or path == "/index.html":
            self.send_file(INDEX_HTML, "text/html; charset=utf-8")
            return

        if path == "/api/health":
            self.send_json(HTTPStatus.OK, {"ok": True})
            return

        # GET /api/rooms/<roomId>
        m = re.fullmatch(r"/api/rooms/([a-z0-9-]+)", path)
        if m:
            room_id = m.group(1)
            with DB_LOCK:
                conn = get_conn()
                try:
                    payload = room_public_payload(conn, room_id)
                finally:
                    conn.close()
            if not payload:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": "ROOM_NOT_FOUND", "message": "This Christmas room was not found."})
                return
            self.send_json(HTTPStatus.OK, payload)
            return

        # GET /api/rooms/<roomId>/admin?token=...
        m = re.fullmatch(r"/api/rooms/([a-z0-9-]+)/admin", path)
        if m:
            room_id = m.group(1)
            qs = parse_qs(parsed.query)
            token = (qs.get("token") or [""])[0]
            with DB_LOCK:
                conn = get_conn()
                try:
                    room = verify_admin(conn, room_id, token)
                    if not room:
                        self.send_json(HTTPStatus.FORBIDDEN, {"error": "FORBIDDEN", "message": "Invalid admin link or token."})
                        return
                    rows = conn.execute(
                        """
                        SELECT id, name, drawn, drawn_at, pin_reset
                        FROM participants
                        WHERE room_id = ?
                        ORDER BY sort_order ASC
                        """,
                        (room_id,),
                    ).fetchall()
                    participants = [
                        {
                            "id": r["id"],
                            "name": r["name"],
                            "drawn": bool(r["drawn"]),
                            "drawnAt": r["drawn_at"],
                            "pinReset": bool(r["pin_reset"]),
                        }
                        for r in rows
                    ]
                finally:
                    conn.close()
            self.send_json(
                HTTPStatus.OK,
                {
                    "roomId": room["id"],
                    "eventName": room["event_name"],
                    "note": room["note"],
                    "participants": participants,
                    "drawnCount": sum(1 for p in participants if p["drawn"]),
                    "totalCount": len(participants),
                },
            )
            return

        self.send_json(HTTPStatus.NOT_FOUND, {"error": "NOT_FOUND", "message": "Not found"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        # POST /api/rooms
        if path == "/api/rooms":
            data = self.read_json_body()
            if not data:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "INVALID_BODY", "message": "Invalid JSON request."})
                return
            raw_names = data.get("participants")
            if not isinstance(raw_names, list):
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "INVALID_PARTICIPANTS", "message": "Participants list is required."})
                return
            names = normalize_names(raw_names)
            if len(names) < 3:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "TOO_FEW", "message": "Please add at least 3 different people."})
                return
            if len(names) > 100:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "TOO_MANY", "message": "Maximum 100 people per draw."})
                return

            event_name = re.sub(r"\s+", " ", str(data.get("eventName") or "").strip())[:60]
            if not event_name:
                event_name = "Christmas Secret Santa"
            note = re.sub(r"\s+", " ", str(data.get("note") or "").strip())[:140]

            admin_token = secrets.token_urlsafe(18)
            now = int(time.time())
            p_ids = [secrets.token_urlsafe(9) for _ in names]
            assignments = make_cycle_assignments(p_ids)

            with DB_LOCK:
                conn = get_conn()
                try:
                    room_id = make_room_id()
                    while conn.execute("SELECT 1 FROM rooms WHERE id = ?", (room_id,)).fetchone():
                        room_id = make_room_id()

                    conn.execute(
                        "INSERT INTO rooms (id, admin_token, event_name, note, created_at) VALUES (?, ?, ?, ?, ?)",
                        (room_id, admin_token, event_name, note, now),
                    )
                    for idx, (pid, pname) in enumerate(zip(p_ids, names)):
                        conn.execute(
                            """
                            INSERT INTO participants (id, room_id, name, sort_order, target_id, drawn)
                            VALUES (?, ?, ?, ?, ?, 0)
                            """,
                            (pid, room_id, pname, idx, assignments[pid]),
                        )
                    conn.commit()
                    payload = room_public_payload(conn, room_id)
                finally:
                    conn.close()

            payload["adminToken"] = admin_token
            self.send_json(HTTPStatus.CREATED, payload)
            return

        # POST /api/rooms/<roomId>/draw
        m = re.fullmatch(r"/api/rooms/([a-z0-9-]+)/draw", path)
        if m:
            room_id = m.group(1)
            data = self.read_json_body()
            if not data:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "INVALID_BODY", "message": "Invalid JSON request."})
                return
            participant_id = str(data.get("participantId") or "").strip()
            pin = str(data.get("pin") or "").strip()
            if not participant_id:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "MISSING_NAME", "message": "Please select your name first."})
                return
            if not valid_pin(pin):
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "INVALID_PIN_FORMAT", "message": "Please enter a 4-digit PIN (numbers only)."})
                return

            with DB_LOCK:
                conn = get_conn()
                try:
                    row = conn.execute(
                        """
                        SELECT p.id, p.name, p.target_id, p.drawn, p.pin_reset, t.name AS target_name
                        FROM participants p
                        JOIN participants t ON t.id = p.target_id
                        WHERE p.room_id = ? AND p.id = ?
                        """,
                        (room_id, participant_id),
                    ).fetchone()
                    if not row:
                        self.send_json(HTTPStatus.NOT_FOUND, {"error": "NOT_FOUND", "message": "Participant not found in this room."})
                        return

                    if row["drawn"] and not row["pin_reset"]:
                        self.send_json(
                            HTTPStatus.CONFLICT,
                            {
                                "error": "ALREADY_DRAWN",
                                "message": f"{row['name']} has already drawn! Enter your 4-digit PIN to view your Secret Santa match.",
                            },
                        )
                        return

                    salt = secrets.token_hex(8)
                    pin_h = hash_pin(pin, salt)
                    claim_token = secrets.token_urlsafe(18)
                    now = int(time.time())

                    if row["drawn"] and row["pin_reset"]:
                        # Keep original target_id and drawn_at; just set new PIN
                        conn.execute(
                            """
                            UPDATE participants
                            SET pin_salt = ?, pin_hash = ?, claim_token = ?, pin_reset = 0
                            WHERE id = ? AND room_id = ?
                            """,
                            (salt, pin_h, claim_token, participant_id, room_id),
                        )
                    else:
                        conn.execute(
                            """
                            UPDATE participants
                            SET drawn = 1, drawn_at = ?, pin_salt = ?, pin_hash = ?, claim_token = ?, pin_reset = 0
                            WHERE id = ? AND room_id = ? AND drawn = 0
                            """,
                            (now, salt, pin_h, claim_token, participant_id, room_id),
                        )
                    conn.commit()
                    updated = room_public_payload(conn, room_id)
                finally:
                    conn.close()

            self.send_json(
                HTTPStatus.OK,
                {
                    "participantId": row["id"],
                    "participantName": row["name"],
                    "recipientName": row["target_name"],
                    "claimToken": claim_token,
                    "room": updated,
                },
            )
            return

        # POST /api/rooms/<roomId>/reveal
        m = re.fullmatch(r"/api/rooms/([a-z0-9-]+)/reveal", path)
        if m:
            room_id = m.group(1)
            data = self.read_json_body()
            if not data:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "INVALID_BODY", "message": "Invalid JSON request."})
                return
            participant_id = str(data.get("participantId") or "").strip()
            pin = str(data.get("pin") or "").strip()
            claim_token = str(data.get("claimToken") or "").strip()

            with DB_LOCK:
                conn = get_conn()
                try:
                    row = conn.execute(
                        """
                        SELECT p.id, p.name, p.drawn, p.pin_salt, p.pin_hash, p.claim_token, p.pin_reset,
                               t.name AS target_name
                        FROM participants p
                        JOIN participants t ON t.id = p.target_id
                        WHERE p.room_id = ? AND p.id = ?
                        """,
                        (room_id, participant_id),
                    ).fetchone()
                finally:
                    conn.close()

            if not row:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": "NOT_FOUND", "message": "Participant not found."})
                return
            if not row["drawn"]:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "NOT_DRAWN", "message": "This person has not drawn yet."})
                return
            if row["pin_reset"]:
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "PIN_RESET_REQUIRED", "message": "Admin unlocked your PIN. Set a new 4-digit PIN to view your match."})
                return

            ok = False
            if claim_token and row["claim_token"] and hmac.compare_digest(claim_token, row["claim_token"]):
                ok = True
            elif valid_pin(pin) and row["pin_salt"] and row["pin_hash"]:
                if hmac.compare_digest(hash_pin(pin, row["pin_salt"]), row["pin_hash"]):
                    ok = True

            if not ok:
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "INVALID_PIN", "message": "Wrong 4-digit PIN. Ask the organizer to unlock if you forgot it."})
                return

            self.send_json(
                HTTPStatus.OK,
                {
                    "participantId": row["id"],
                    "participantName": row["name"],
                    "recipientName": row["target_name"],
                    "claimToken": row["claim_token"],
                },
            )
            return

        # POST /api/rooms/<roomId>/admin/add
        m = re.fullmatch(r"/api/rooms/([a-z0-9-]+)/admin/add", path)
        if m:
            room_id = m.group(1)
            data = self.read_json_body()
            if not data:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "INVALID_BODY", "message": "Invalid JSON request."})
                return
            token = str(data.get("token") or "").strip()
            raw_name = str(data.get("name") or "")
            cleaned = normalize_names([raw_name])
            if not cleaned:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "INVALID_NAME", "message": "Please enter a valid name."})
                return
            new_name = cleaned[0]

            with DB_LOCK:
                conn = get_conn()
                try:
                    room = verify_admin(conn, room_id, token)
                    if not room:
                        self.send_json(HTTPStatus.FORBIDDEN, {"error": "FORBIDDEN", "message": "Invalid admin token."})
                        return
                    rows = conn.execute(
                        "SELECT id, name, sort_order, target_id, drawn FROM participants WHERE room_id = ? ORDER BY sort_order ASC",
                        (room_id,),
                    ).fetchall()
                    if any(r["name"].lower() == new_name.lower() for r in rows):
                        self.send_json(HTTPStatus.CONFLICT, {"error": "DUPLICATE_NAME", "message": "That name is already in the list."})
                        return
                    if len(rows) >= 100:
                        self.send_json(HTTPStatus.BAD_REQUEST, {"error": "TOO_MANY", "message": "Maximum 100 participants reached."})
                        return

                    new_id = secrets.token_urlsafe(9)
                    next_order = (max((r["sort_order"] for r in rows), default=-1)) + 1
                    undrawn = [r for r in rows if not r["drawn"]]
                    if not undrawn:
                        self.send_json(
                            HTTPStatus.CONFLICT,
                            {
                                "error": "ALL_DRAWN",
                                "message": "Everyone has already drawn! Reset the draw to add another person.",
                            },
                        )
                        return

                    if len(undrawn) == len(rows):
                        # Nobody drew yet — regenerate clean cycle with the new person
                        all_ids = [r["id"] for r in rows] + [new_id]
                        assignments = make_cycle_assignments(all_ids)
                        conn.execute(
                            "INSERT INTO participants (id, room_id, name, sort_order, target_id, drawn) VALUES (?, ?, ?, ?, ?, 0)",
                            (new_id, room_id, new_name, next_order, assignments[new_id]),
                        )
                        for r in rows:
                            conn.execute(
                                "UPDATE participants SET target_id = ? WHERE id = ? AND room_id = ?",
                                (assignments[r["id"]], r["id"], room_id),
                            )
                    else:
                        # Splice new person into an undrawn giver's edge: G -> New -> T
                        giver = RNG.choice(undrawn)
                        conn.execute(
                            "INSERT INTO participants (id, room_id, name, sort_order, target_id, drawn) VALUES (?, ?, ?, ?, ?, 0)",
                            (new_id, room_id, new_name, next_order, giver["target_id"]),
                        )
                        conn.execute(
                            "UPDATE participants SET target_id = ? WHERE id = ? AND room_id = ?",
                            (new_id, giver["id"], room_id),
                        )

                    conn.commit()
                    updated_rows = conn.execute(
                        "SELECT id, name, drawn, drawn_at, pin_reset FROM participants WHERE room_id = ? ORDER BY sort_order ASC",
                        (room_id,),
                    ).fetchall()
                finally:
                    conn.close()

            self.send_json(
                HTTPStatus.OK,
                {
                    "added": {"id": new_id, "name": new_name},
                    "participants": [
                        {
                            "id": r["id"],
                            "name": r["name"],
                            "drawn": bool(r["drawn"]),
                            "drawnAt": r["drawn_at"],
                            "pinReset": bool(r["pin_reset"]),
                        }
                        for r in updated_rows
                    ],
                },
            )
            return

        # POST /api/rooms/<roomId>/admin/unlock
        m = re.fullmatch(r"/api/rooms/([a-z0-9-]+)/admin/unlock", path)
        if m:
            room_id = m.group(1)
            data = self.read_json_body()
            if not data:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "INVALID_BODY", "message": "Invalid JSON request."})
                return
            token = str(data.get("token") or "").strip()
            participant_id = str(data.get("participantId") or "").strip()
            with DB_LOCK:
                conn = get_conn()
                try:
                    room = verify_admin(conn, room_id, token)
                    if not room:
                        self.send_json(HTTPStatus.FORBIDDEN, {"error": "FORBIDDEN", "message": "Invalid admin token."})
                        return
                    cur = conn.execute(
                        """
                        UPDATE participants
                        SET pin_reset = 1, pin_salt = NULL, pin_hash = NULL, claim_token = NULL
                        WHERE id = ? AND room_id = ? AND drawn = 1
                        """,
                        (participant_id, room_id),
                    )
                    conn.commit()
                    if cur.rowcount == 0:
                        self.send_json(HTTPStatus.BAD_REQUEST, {"error": "CANNOT_UNLOCK", "message": "Participant has not drawn yet."})
                        return
                finally:
                    conn.close()
            self.send_json(HTTPStatus.OK, {"ok": True})
            return

        # POST /api/rooms/<roomId>/admin/reset
        m = re.fullmatch(r"/api/rooms/([a-z0-9-]+)/admin/reset", path)
        if m:
            room_id = m.group(1)
            data = self.read_json_body()
            if not data:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "INVALID_BODY", "message": "Invalid JSON request."})
                return
            token = str(data.get("token") or "").strip()
            with DB_LOCK:
                conn = get_conn()
                try:
                    room = verify_admin(conn, room_id, token)
                    if not room:
                        self.send_json(HTTPStatus.FORBIDDEN, {"error": "FORBIDDEN", "message": "Invalid admin token."})
                        return
                    rows = conn.execute(
                        "SELECT id FROM participants WHERE room_id = ? ORDER BY sort_order ASC",
                        (room_id,),
                    ).fetchall()
                    ids = [r["id"] for r in rows]
                    assignments = make_cycle_assignments(ids)
                    for pid in ids:
                        conn.execute(
                            """
                            UPDATE participants
                            SET target_id = ?, drawn = 0, drawn_at = NULL, pin_salt = NULL, pin_hash = NULL, claim_token = NULL, pin_reset = 0
                            WHERE id = ? AND room_id = ?
                            """,
                            (assignments[pid], pid, room_id),
                        )
                    conn.commit()
                finally:
                    conn.close()
            self.send_json(HTTPStatus.OK, {"ok": True})
            return

        self.send_json(HTTPStatus.NOT_FOUND, {"error": "NOT_FOUND", "message": "Not found"})


def run_server(host: str = HOST, port: int = PORT) -> None:
    init_db()
    server = ThreadingHTTPServer((host, port), SantaHandler)
    print(f"Christmas Secret Santa server running at http://localhost:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down...")
    finally:
        server.server_close()


if __name__ == "__main__":
    run_server()
