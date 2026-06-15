from __future__ import annotations

import os
import re
import sqlite3
import uuid
from datetime import datetime
from pathlib import Path

from flask import (
    Flask,
    g,
    jsonify,
    render_template,
    request,
    send_from_directory,
    session,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename


BASE_DIR = Path(__file__).resolve().parent
DATABASE = BASE_DIR / "data" / "notenest.sqlite3"
UPLOAD_DIR = BASE_DIR / "uploads"
MAX_UPLOAD_BYTES = 12 * 1024 * 1024
ALLOWED_HTML_TAGS = {
    "p",
    "br",
    "strong",
    "b",
    "em",
    "i",
    "u",
    "ul",
    "ol",
    "li",
    "h2",
    "h3",
    "div",
    "blockquote",
    "code",
    "pre",
}
VISIBILITY_OPTIONS = {"private", "public", "followers", "selected"}


app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 60 * 60 * 24 * 7
app.secret_key = os.environ.get("NOTENEST_SECRET_KEY", "notenest-dev-secret-key")


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        DATABASE.parent.mkdir(exist_ok=True)
        UPLOAD_DIR.mkdir(exist_ok=True)
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_: object) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def now_iso() -> str:
    return datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def column_exists(table: str, column: str) -> bool:
    rows = get_db().execute(f"PRAGMA table_info({table})").fetchall()
    return any(row["name"] == column for row in rows)


def split_stored_list(value: str | None) -> list[str]:
    if not value:
        return []
    return [item.strip() for item in value.split(",") if item.strip()]


def normalize_visibility(value: str | None) -> str:
    return value if value in VISIBILITY_OPTIONS else "private"


def sanitize_note_html(value: str) -> str:
    value = re.sub(r"(?is)<(script|style).*?>.*?</\1>", "", value)
    value = re.sub(r"\s+on\w+\s*=\s*(['\"]).*?\1", "", value)
    value = re.sub(r"\s+(href|src)\s*=\s*(['\"])\s*javascript:.*?\2", "", value, flags=re.I)

    def clean_tag(match: re.Match) -> str:
        slash, tag = match.group(1), match.group(2).lower()
        if tag not in ALLOWED_HTML_TAGS:
            return ""
        if tag == "br":
            return "<br>"
        return f"<{slash}{tag}>"

    return re.sub(r"<\s*(/?)\s*([a-zA-Z0-9]+)(?:\s[^>]*)?>", clean_tag, value).strip()


def current_user_id() -> int | None:
    return session.get("user_id")


def current_user() -> sqlite3.Row | None:
    user_id = current_user_id()
    if not user_id:
        return None
    return get_db().execute(
        "SELECT id, name, email, created_at FROM users WHERE id = ?", (user_id,)
    ).fetchone()


def require_user() -> sqlite3.Row | None:
    user = current_user()
    if user is None:
        return None
    return user


def attachments_for_note(note_id: int) -> list[dict]:
    rows = get_db().execute(
        """
        SELECT id, original_name, stored_name, content_type, size_bytes, created_at
        FROM attachments
        WHERE note_id = ?
        ORDER BY created_at DESC
        """,
        (note_id,),
    ).fetchall()
    return [dict(row) for row in rows]


def comment_count(note_id: int) -> int:
    return get_db().execute(
        "SELECT COUNT(*) FROM comments WHERE note_id = ?", (note_id,)
    ).fetchone()[0]


def like_meta(note_id: int, user_id: int | None) -> tuple[int, bool]:
    db = get_db()
    count = db.execute("SELECT COUNT(*) FROM likes WHERE note_id = ?", (note_id,)).fetchone()[0]
    liked = False
    if user_id:
        liked = (
            db.execute(
                "SELECT 1 FROM likes WHERE note_id = ? AND user_id = ?", (note_id, user_id)
            ).fetchone()
            is not None
        )
    return count, liked


def bookmark_meta(note_id: int, user_id: int | None) -> bool:
    if not user_id:
        return False
    return (
        get_db()
        .execute(
            "SELECT 1 FROM bookmarks WHERE note_id = ? AND user_id = ?",
            (note_id, user_id),
        )
        .fetchone()
        is not None
    )


def follow_meta(author_id: int, user_id: int | None) -> tuple[int, bool]:
    db = get_db()
    followers = db.execute(
        "SELECT COUNT(*) FROM follows WHERE following_id = ?", (author_id,)
    ).fetchone()[0]
    following = False
    if user_id and user_id != author_id:
        following = (
            db.execute(
                "SELECT 1 FROM follows WHERE follower_id = ? AND following_id = ?",
                (user_id, author_id),
            ).fetchone()
            is not None
        )
    return followers, following


def selected_viewer_matches(note: dict, user: sqlite3.Row) -> bool:
    allowed = {item.lower() for item in split_stored_list(note.get("shared_with"))}
    return user["email"].lower() in allowed or user["name"].lower() in allowed


def can_view_note(note: sqlite3.Row | dict, user: sqlite3.Row) -> bool:
    note_dict = dict(note)
    if note_dict["user_id"] == user["id"]:
        return True
    visibility = note_dict.get("visibility", "private")
    if visibility == "public":
        return True
    if visibility == "followers":
        return (
            get_db()
            .execute(
                "SELECT 1 FROM follows WHERE follower_id = ? AND following_id = ?",
                (user["id"], note_dict["user_id"]),
            )
            .fetchone()
            is not None
        )
    if visibility == "selected":
        return selected_viewer_matches(note_dict, user)
    return False


def row_to_note(row: sqlite3.Row) -> dict:
    note = dict(row)
    note["tags"] = split_stored_list(note.get("tags"))
    note["shared_with"] = split_stored_list(note.get("shared_with"))
    note["attachments"] = attachments_for_note(note["id"])
    count, liked = like_meta(note["id"], current_user_id())
    note["like_count"] = count
    note["liked_by_me"] = liked
    note["bookmarked_by_me"] = bookmark_meta(note["id"], current_user_id())
    note["comment_count"] = comment_count(note["id"])
    followers, following = follow_meta(note["user_id"], current_user_id())
    note["author_followers"] = followers
    note["following_author"] = following
    return note


def init_db() -> None:
    db = get_db()
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL DEFAULT 1,
            title TEXT NOT NULL,
            subject TEXT NOT NULL DEFAULT 'General',
            body TEXT NOT NULL,
            tags TEXT NOT NULL DEFAULT '',
            shared_with TEXT NOT NULL DEFAULT '',
            visibility TEXT NOT NULL DEFAULT 'private',
            pinned INTEGER NOT NULL DEFAULT 0,
            color TEXT NOT NULL DEFAULT 'mint',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS attachments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            note_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            original_name TEXT NOT NULL,
            stored_name TEXT NOT NULL,
            content_type TEXT NOT NULL DEFAULT 'application/octet-stream',
            size_bytes INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            FOREIGN KEY(note_id) REFERENCES notes(id),
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS likes (
            user_id INTEGER NOT NULL,
            note_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY(user_id, note_id),
            FOREIGN KEY(user_id) REFERENCES users(id),
            FOREIGN KEY(note_id) REFERENCES notes(id)
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS bookmarks (
            user_id INTEGER NOT NULL,
            note_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY(user_id, note_id),
            FOREIGN KEY(user_id) REFERENCES users(id),
            FOREIGN KEY(note_id) REFERENCES notes(id)
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            note_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            body TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(note_id) REFERENCES notes(id),
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
        """
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS follows (
            follower_id INTEGER NOT NULL,
            following_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY(follower_id, following_id),
            FOREIGN KEY(follower_id) REFERENCES users(id),
            FOREIGN KEY(following_id) REFERENCES users(id)
        )
        """
    )

    if not column_exists("notes", "user_id"):
        db.execute("ALTER TABLE notes ADD COLUMN user_id INTEGER NOT NULL DEFAULT 1")
    if not column_exists("notes", "visibility"):
        db.execute("ALTER TABLE notes ADD COLUMN visibility TEXT NOT NULL DEFAULT 'private'")

    db.executescript(
        """
        CREATE INDEX IF NOT EXISTS idx_notes_user_id ON notes(user_id);
        CREATE INDEX IF NOT EXISTS idx_notes_visibility ON notes(visibility);
        CREATE INDEX IF NOT EXISTS idx_notes_subject ON notes(subject);
        CREATE INDEX IF NOT EXISTS idx_notes_updated_at ON notes(updated_at);
        CREATE INDEX IF NOT EXISTS idx_attachments_note_id ON attachments(note_id);
        CREATE INDEX IF NOT EXISTS idx_likes_note_id ON likes(note_id);
        CREATE INDEX IF NOT EXISTS idx_comments_note_id ON comments(note_id);
        CREATE INDEX IF NOT EXISTS idx_bookmarks_user_id ON bookmarks(user_id);
        CREATE INDEX IF NOT EXISTS idx_bookmarks_note_id ON bookmarks(note_id);
        CREATE INDEX IF NOT EXISTS idx_follows_follower_id ON follows(follower_id);
        CREATE INDEX IF NOT EXISTS idx_follows_following_id ON follows(following_id);
        """
    )

    demo = db.execute("SELECT id FROM users WHERE email = ?", ("demo@notenest.local",)).fetchone()
    timestamp = now_iso()
    if demo is None:
        cursor = db.execute(
            """
            INSERT INTO users (name, email, password_hash, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (
                "Demo Student",
                "demo@notenest.local",
                generate_password_hash("demo123"),
                timestamp,
            ),
        )
        demo_id = cursor.lastrowid
    else:
        demo_id = demo["id"]

    count = db.execute("SELECT COUNT(*) FROM notes").fetchone()[0]
    if count == 0:
        seed_notes = [
            (
                demo_id,
                "Database basics",
                "Computer Science",
                "<p>A database stores notes in one reliable place. Tables hold rows, and search becomes faster when important fields are structured.</p>",
                "database,backend,exam",
                "Rhythm,Prasan",
                "public",
                1,
                "blue",
            ),
            (
                demo_id,
                "Physics formula review",
                "Physics",
                "<p>Keep formulas grouped by chapter. Add a quick example below each formula so revision is easier before tests.</p>",
                "revision,formula",
                "Samjhana",
                "public",
                0,
                "amber",
            ),
            (
                demo_id,
                "Project checklist",
                "NoteNest",
                "<ul><li>Finish UI design</li><li>Connect Flask routes</li><li>Test create, edit, delete, and upload</li></ul>",
                "project,team,priority",
                "nEXTgEN",
                "private",
                1,
                "rose",
            ),
        ]
        db.executemany(
            """
            INSERT INTO notes
            (user_id, title, subject, body, tags, shared_with, visibility, pinned, color, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [note + (timestamp, timestamp) for note in seed_notes],
        )
    else:
        db.execute("UPDATE notes SET user_id = ? WHERE user_id IS NULL", (demo_id,))
        db.execute("UPDATE notes SET visibility = 'public' WHERE visibility = 'private' AND shared_with != ''")
    db.commit()


@app.before_request
def ensure_database() -> None:
    init_db()


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/auth/me")
def auth_me():
    user = current_user()
    if user is None:
        return jsonify({"user": None})
    return jsonify({"user": dict(user)})


@app.post("/api/auth/login")
def auth_login():
    data = request.get_json(force=True)
    email = data.get("email", "").strip().lower()
    password = data.get("password", "")
    user = get_db().execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if user is None or not check_password_hash(user["password_hash"], password):
        return jsonify({"error": "Invalid email or password."}), 401
    session["user_id"] = user["id"]
    return jsonify({"user": {"id": user["id"], "name": user["name"], "email": user["email"]}})


@app.post("/api/auth/register")
def auth_register():
    data = request.get_json(force=True)
    name = data.get("name", "").strip()
    email = data.get("email", "").strip().lower()
    password = data.get("password", "")
    if not name or not email or len(password) < 6:
        return jsonify({"error": "Name, email, and a 6+ character password are required."}), 400
    try:
        cursor = get_db().execute(
            """
            INSERT INTO users (name, email, password_hash, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (name, email, generate_password_hash(password), now_iso()),
        )
        get_db().commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "An account with that email already exists."}), 409
    session["user_id"] = cursor.lastrowid
    return jsonify({"user": {"id": cursor.lastrowid, "name": name, "email": email}}), 201


@app.post("/api/auth/logout")
def auth_logout():
    session.clear()
    return jsonify({"ok": True})


@app.get("/api/users")
def list_users():
    user = require_user()
    if user is None:
        return jsonify({"error": "Login required."}), 401
    rows = get_db().execute(
        """
        SELECT id, name, email, created_at
        FROM users
        WHERE id != ?
        ORDER BY name COLLATE NOCASE
        """,
        (user["id"],),
    ).fetchall()
    users = []
    for row in rows:
        item = dict(row)
        followers, following = follow_meta(item["id"], user["id"])
        item["followers"] = followers
        item["following"] = following
        item["shared_notes"] = get_db().execute(
            "SELECT COUNT(*) FROM notes WHERE user_id = ? AND visibility != 'private'",
            (item["id"],),
        ).fetchone()[0]
        users.append(item)
    return jsonify({"users": users})


@app.post("/api/users/<int:user_id>/follow")
def toggle_follow(user_id: int):
    user = require_user()
    if user is None:
        return jsonify({"error": "Login required."}), 401
    if user_id == user["id"]:
        return jsonify({"error": "You cannot follow yourself."}), 400
    target = get_db().execute("SELECT id FROM users WHERE id = ?", (user_id,)).fetchone()
    if target is None:
        return jsonify({"error": "User not found."}), 404
    existing = get_db().execute(
        "SELECT 1 FROM follows WHERE follower_id = ? AND following_id = ?",
        (user["id"], user_id),
    ).fetchone()
    if existing:
        get_db().execute(
            "DELETE FROM follows WHERE follower_id = ? AND following_id = ?",
            (user["id"], user_id),
        )
        following = False
    else:
        get_db().execute(
            "INSERT INTO follows (follower_id, following_id, created_at) VALUES (?, ?, ?)",
            (user["id"], user_id, now_iso()),
        )
        following = True
    get_db().commit()
    followers, _ = follow_meta(user_id, user["id"])
    return jsonify({"user_id": user_id, "following": following, "followers": followers})


@app.get("/api/dashboard")
def dashboard():
    user = require_user()
    if user is None:
        return jsonify({"error": "Login required."}), 401
    rows = get_db().execute(
        "SELECT * FROM notes WHERE user_id = ? ORDER BY updated_at DESC", (user["id"],)
    ).fetchall()
    notes = [row_to_note(row) for row in rows]
    subjects = sorted({note["subject"] for note in notes})
    tags = sorted({tag for note in notes for tag in note["tags"]})
    attachment_count = sum(len(note["attachments"]) for note in notes)
    recent = notes[:4]
    return jsonify(
        {
            "total_notes": len(notes),
            "pinned_notes": sum(1 for note in notes if note["pinned"]),
            "shared_notes": sum(1 for note in notes if note["visibility"] != "private"),
            "private_notes": sum(1 for note in notes if note["visibility"] == "private"),
            "subjects": len(subjects),
            "tags": len(tags),
            "attachments": attachment_count,
            "saved_notes": get_db().execute(
                "SELECT COUNT(*) FROM bookmarks WHERE user_id = ?", (user["id"],)
            ).fetchone()[0],
            "following": get_db().execute(
                "SELECT COUNT(*) FROM follows WHERE follower_id = ?", (user["id"],)
            ).fetchone()[0],
            "followers": get_db().execute(
                "SELECT COUNT(*) FROM follows WHERE following_id = ?", (user["id"],)
            ).fetchone()[0],
            "recent": recent,
        }
    )


@app.get("/api/notes")
def list_notes():
    user = require_user()
    if user is None:
        return jsonify({"error": "Login required."}), 401
    q = request.args.get("q", "").strip().lower()
    subject = request.args.get("subject", "").strip()
    tag = request.args.get("tag", "").strip().lower()
    status = request.args.get("status", "my").strip()
    try:
        limit = min(max(int(request.args.get("limit", "12")), 1), 50)
        offset = max(int(request.args.get("offset", "0")), 0)
    except ValueError:
        limit = 12
        offset = 0

    if status in {"feed", "following", "saved"}:
        rows = get_db().execute(
            """
            SELECT notes.*, users.name AS author_name, users.email AS author_email
            FROM notes
            JOIN users ON users.id = notes.user_id
            ORDER BY notes.updated_at DESC
            """
        ).fetchall()
    else:
        rows = get_db().execute(
            """
            SELECT notes.*, users.name AS author_name, users.email AS author_email
            FROM notes
            JOIN users ON users.id = notes.user_id
            WHERE notes.user_id = ?
            ORDER BY notes.pinned DESC, notes.updated_at DESC
            """,
            (user["id"],),
        ).fetchall()
    visible_rows = [row for row in rows if can_view_note(row, user)]
    all_notes = [row_to_note(row) for row in visible_rows]
    notes = all_notes
    if status in {"feed", "following", "saved"}:
        notes = [note for note in notes if note["visibility"] != "private"]
        all_notes = notes

    if q:
        notes = [
            note
            for note in notes
            if q
            in " ".join(
                [
                    note["title"],
                    note["subject"],
                    note["body"],
                    " ".join(note["tags"]),
                    " ".join(note["shared_with"]),
                    " ".join(att["original_name"] for att in note["attachments"]),
                ]
            ).lower()
        ]
    if subject:
        notes = [note for note in notes if note["subject"] == subject]
    if tag:
        notes = [note for note in notes if tag in [t.lower() for t in note["tags"]]]
    if status == "private":
        notes = [note for note in notes if note["visibility"] == "private"]
    if status == "public":
        notes = [note for note in notes if note["visibility"] != "private"]
    if status == "followers":
        notes = [note for note in notes if note["visibility"] == "followers"]
    if status == "selected":
        notes = [note for note in notes if note["visibility"] == "selected"]
    if status == "following":
        notes = [note for note in notes if note["following_author"]]
    if status == "saved":
        notes = [note for note in notes if note["bookmarked_by_me"]]
    if status == "pinned":
        notes = [note for note in notes if note["pinned"]]
    if status == "shared":
        notes = [note for note in notes if note["shared_with"]]
    if status == "attachments":
        notes = [note for note in notes if note["attachments"]]

    subjects = sorted({note["subject"] for note in all_notes})
    tags = sorted({tag for note in all_notes for tag in note["tags"]})
    total = len(notes)
    paged_notes = notes[offset : offset + limit]

    return jsonify(
        {
            "notes": paged_notes,
            "subjects": subjects,
            "tags": tags,
            "total": total,
            "limit": limit,
            "offset": offset,
            "has_more": offset + limit < total,
        }
    )


@app.post("/api/notes")
def create_note():
    user = require_user()
    if user is None:
        return jsonify({"error": "Login required."}), 401
    data = request.get_json(force=True)
    title = data.get("title", "").strip()
    body = sanitize_note_html(data.get("body", ""))
    if not title or not body:
        return jsonify({"error": "Title and note body are required."}), 400

    timestamp = now_iso()
    cursor = get_db().execute(
        """
        INSERT INTO notes
        (user_id, title, subject, body, tags, shared_with, visibility, pinned, color, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user["id"],
            title,
            data.get("subject", "General").strip() or "General",
            body,
            ",".join(data.get("tags", [])),
            ",".join(data.get("shared_with", [])),
            normalize_visibility(data.get("visibility")),
            int(bool(data.get("pinned", False))),
            data.get("color", "mint"),
            timestamp,
            timestamp,
        ),
    )
    get_db().commit()
    row = get_db().execute(
        "SELECT * FROM notes WHERE id = ? AND user_id = ?", (cursor.lastrowid, user["id"])
    ).fetchone()
    return jsonify(row_to_note(row)), 201


@app.put("/api/notes/<int:note_id>")
def update_note(note_id: int):
    user = require_user()
    if user is None:
        return jsonify({"error": "Login required."}), 401
    data = request.get_json(force=True)
    existing = get_db().execute(
        "SELECT * FROM notes WHERE id = ? AND user_id = ?", (note_id, user["id"])
    ).fetchone()
    if existing is None:
        return jsonify({"error": "Note not found."}), 404

    title = data.get("title", existing["title"]).strip()
    body = sanitize_note_html(data.get("body", existing["body"]))
    if not title or not body:
        return jsonify({"error": "Title and note body are required."}), 400

    get_db().execute(
        """
        UPDATE notes
        SET title = ?, subject = ?, body = ?, tags = ?, shared_with = ?, visibility = ?,
            pinned = ?, color = ?, updated_at = ?
        WHERE id = ? AND user_id = ?
        """,
        (
            title,
            data.get("subject", existing["subject"]).strip() or "General",
            body,
            ",".join(data.get("tags", row_to_note(existing)["tags"])),
            ",".join(data.get("shared_with", row_to_note(existing)["shared_with"])),
            normalize_visibility(data.get("visibility", existing["visibility"])),
            int(bool(data.get("pinned", existing["pinned"]))),
            data.get("color", existing["color"]),
            now_iso(),
            note_id,
            user["id"],
        ),
    )
    get_db().commit()
    row = get_db().execute(
        "SELECT * FROM notes WHERE id = ? AND user_id = ?", (note_id, user["id"])
    ).fetchone()
    return jsonify(row_to_note(row))


@app.delete("/api/notes/<int:note_id>")
def delete_note(note_id: int):
    user = require_user()
    if user is None:
        return jsonify({"error": "Login required."}), 401
    attachments = get_db().execute(
        "SELECT stored_name FROM attachments WHERE note_id = ? AND user_id = ?",
        (note_id, user["id"]),
    ).fetchall()
    get_db().execute(
        "DELETE FROM attachments WHERE note_id = ? AND user_id = ?", (note_id, user["id"])
    )
    get_db().execute("DELETE FROM likes WHERE note_id = ?", (note_id,))
    get_db().execute("DELETE FROM bookmarks WHERE note_id = ?", (note_id,))
    get_db().execute("DELETE FROM comments WHERE note_id = ?", (note_id,))
    result = get_db().execute(
        "DELETE FROM notes WHERE id = ? AND user_id = ?", (note_id, user["id"])
    )
    get_db().commit()
    if result.rowcount == 0:
        return jsonify({"error": "Note not found."}), 404
    for attachment in attachments:
        path = UPLOAD_DIR / attachment["stored_name"]
        if path.exists():
            path.unlink()
    return jsonify({"ok": True})


@app.post("/api/notes/<int:note_id>/pin")
def toggle_pin(note_id: int):
    user = require_user()
    if user is None:
        return jsonify({"error": "Login required."}), 401
    row = get_db().execute(
        "SELECT pinned FROM notes WHERE id = ? AND user_id = ?", (note_id, user["id"])
    ).fetchone()
    if row is None:
        return jsonify({"error": "Note not found."}), 404
    get_db().execute(
        "UPDATE notes SET pinned = ?, updated_at = ? WHERE id = ? AND user_id = ?",
        (0 if row["pinned"] else 1, now_iso(), note_id, user["id"]),
    )
    get_db().commit()
    updated = get_db().execute(
        "SELECT * FROM notes WHERE id = ? AND user_id = ?", (note_id, user["id"])
    ).fetchone()
    return jsonify(row_to_note(updated))


@app.post("/api/notes/<int:note_id>/like")
def toggle_like(note_id: int):
    user = require_user()
    if user is None:
        return jsonify({"error": "Login required."}), 401
    note = get_db().execute("SELECT * FROM notes WHERE id = ?", (note_id,)).fetchone()
    if note is None or not can_view_note(note, user) or note["visibility"] == "private":
        return jsonify({"error": "Shared note not found."}), 404
    existing = get_db().execute(
        "SELECT 1 FROM likes WHERE user_id = ? AND note_id = ?", (user["id"], note_id)
    ).fetchone()
    if existing:
        get_db().execute("DELETE FROM likes WHERE user_id = ? AND note_id = ?", (user["id"], note_id))
    else:
        get_db().execute(
            "INSERT INTO likes (user_id, note_id, created_at) VALUES (?, ?, ?)",
            (user["id"], note_id, now_iso()),
        )
    get_db().commit()
    count, liked = like_meta(note_id, user["id"])
    return jsonify({"note_id": note_id, "like_count": count, "liked_by_me": liked})


@app.post("/api/notes/<int:note_id>/bookmark")
def toggle_bookmark(note_id: int):
    user = require_user()
    if user is None:
        return jsonify({"error": "Login required."}), 401
    note = get_db().execute("SELECT * FROM notes WHERE id = ?", (note_id,)).fetchone()
    if note is None or not can_view_note(note, user) or note["visibility"] == "private":
        return jsonify({"error": "Shared note not found."}), 404
    existing = get_db().execute(
        "SELECT 1 FROM bookmarks WHERE user_id = ? AND note_id = ?",
        (user["id"], note_id),
    ).fetchone()
    if existing:
        get_db().execute(
            "DELETE FROM bookmarks WHERE user_id = ? AND note_id = ?", (user["id"], note_id)
        )
        bookmarked = False
    else:
        get_db().execute(
            "INSERT INTO bookmarks (user_id, note_id, created_at) VALUES (?, ?, ?)",
            (user["id"], note_id, now_iso()),
        )
        bookmarked = True
    get_db().commit()
    return jsonify({"note_id": note_id, "bookmarked_by_me": bookmarked})


@app.get("/api/notes/<int:note_id>/comments")
def list_comments(note_id: int):
    user = require_user()
    if user is None:
        return jsonify({"error": "Login required."}), 401
    note = get_db().execute("SELECT * FROM notes WHERE id = ?", (note_id,)).fetchone()
    if note is None or not can_view_note(note, user):
        return jsonify({"error": "Note not found."}), 404
    rows = get_db().execute(
        """
        SELECT comments.id, comments.note_id, comments.user_id, comments.body,
               comments.created_at, users.name AS author_name
        FROM comments
        JOIN users ON users.id = comments.user_id
        WHERE comments.note_id = ?
        ORDER BY comments.created_at ASC
        """,
        (note_id,),
    ).fetchall()
    return jsonify({"comments": [dict(row) for row in rows]})


@app.post("/api/notes/<int:note_id>/comments")
def create_comment(note_id: int):
    user = require_user()
    if user is None:
        return jsonify({"error": "Login required."}), 401
    note = get_db().execute("SELECT * FROM notes WHERE id = ?", (note_id,)).fetchone()
    if note is None or not can_view_note(note, user) or note["visibility"] == "private":
        return jsonify({"error": "Shared note not found."}), 404
    data = request.get_json(force=True)
    body = re.sub(r"\s+", " ", data.get("body", "").strip())
    if not body:
        return jsonify({"error": "Comment cannot be empty."}), 400
    cursor = get_db().execute(
        """
        INSERT INTO comments (note_id, user_id, body, created_at)
        VALUES (?, ?, ?, ?)
        """,
        (note_id, user["id"], body[:600], now_iso()),
    )
    get_db().commit()
    row = get_db().execute(
        """
        SELECT comments.id, comments.note_id, comments.user_id, comments.body,
               comments.created_at, users.name AS author_name
        FROM comments
        JOIN users ON users.id = comments.user_id
        WHERE comments.id = ?
        """,
        (cursor.lastrowid,),
    ).fetchone()
    return jsonify(dict(row)), 201


@app.post("/api/notes/<int:note_id>/attachments")
def upload_attachments(note_id: int):
    user = require_user()
    if user is None:
        return jsonify({"error": "Login required."}), 401
    note = get_db().execute(
        "SELECT id FROM notes WHERE id = ? AND user_id = ?", (note_id, user["id"])
    ).fetchone()
    if note is None:
        return jsonify({"error": "Note not found."}), 404

    files = request.files.getlist("files")
    if not files:
        return jsonify({"error": "Choose at least one file."}), 400

    saved = []
    for file in files:
        original = secure_filename(file.filename or "")
        if not original:
            continue
        stored = f"{uuid.uuid4().hex}_{original}"
        destination = UPLOAD_DIR / stored
        file.save(destination)
        cursor = get_db().execute(
            """
            INSERT INTO attachments
            (note_id, user_id, original_name, stored_name, content_type, size_bytes, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                note_id,
                user["id"],
                original,
                stored,
                file.mimetype or "application/octet-stream",
                destination.stat().st_size,
                now_iso(),
            ),
        )
        saved.append(cursor.lastrowid)
    get_db().execute("UPDATE notes SET updated_at = ? WHERE id = ?", (now_iso(), note_id))
    get_db().commit()
    return jsonify({"attachments": attachments_for_note(note_id), "saved": saved}), 201


@app.delete("/api/attachments/<int:attachment_id>")
def delete_attachment(attachment_id: int):
    user = require_user()
    if user is None:
        return jsonify({"error": "Login required."}), 401
    row = get_db().execute(
        "SELECT * FROM attachments WHERE id = ? AND user_id = ?",
        (attachment_id, user["id"]),
    ).fetchone()
    if row is None:
        return jsonify({"error": "Attachment not found."}), 404
    get_db().execute(
        "DELETE FROM attachments WHERE id = ? AND user_id = ?", (attachment_id, user["id"])
    )
    get_db().commit()
    path = UPLOAD_DIR / row["stored_name"]
    if path.exists():
        path.unlink()
    return jsonify({"ok": True})


@app.get("/attachments/<int:attachment_id>")
def download_attachment(attachment_id: int):
    user = require_user()
    if user is None:
        return jsonify({"error": "Login required."}), 401
    row = get_db().execute(
        """
        SELECT attachments.*, notes.user_id AS user_id, notes.visibility, notes.shared_with
        FROM attachments
        JOIN notes ON notes.id = attachments.note_id
        WHERE attachments.id = ?
        """,
        (attachment_id,),
    ).fetchone()
    if row is None or not can_view_note(row, user):
        return jsonify({"error": "Attachment not found."}), 404
    return send_from_directory(
        UPLOAD_DIR,
        row["stored_name"],
        as_attachment=True,
        download_name=row["original_name"],
    )


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(debug=True, host="127.0.0.1", port=port, use_reloader=False)
