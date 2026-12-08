"""SQLite database layer for TaskFlow with user ownership."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Iterator

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = BASE_DIR / "taskflow.db"

VALID_STATUSES = ("todo", "in_progress", "done")
VALID_PRIORITIES = ("low", "medium", "high")
PBKDF2_ITERATIONS = 200_000

SEED_TASKS = [
    {
        "title": "Set up REST API endpoints",
        "description": "Implement GET, POST, PATCH, and DELETE endpoints for task management with validation.",
        "status": "done",
        "priority": "high",
        "category": "Backend",
        "due_date": None,
    },
    {
        "title": "Design responsive dashboard UI",
        "description": "Build task cards, priority badges, filter tabs, and an accessible modal form.",
        "status": "in_progress",
        "priority": "high",
        "category": "Frontend",
        "due_date": None,
    },
    {
        "title": "Write automated integration tests",
        "description": "Cover database queries, auth isolation, and API CRUD flows using unittest.",
        "status": "todo",
        "priority": "medium",
        "category": "Testing",
        "due_date": None,
    },
    {
        "title": "Prepare internship demo presentation",
        "description": "Document architecture decisions, database schema, and walkthrough steps in README.",
        "status": "todo",
        "priority": "low",
        "category": "Docs",
        "due_date": None,
    },
]


def get_db_path() -> Path:
    """Return the configured SQLite database path."""
    env_path = os.getenv("TASKFLOW_DB_PATH")
    return Path(env_path) if env_path else DEFAULT_DB_PATH


@contextmanager
def get_connection(db_path: Path | None = None) -> Iterator[sqlite3.Connection]:
    """Yield a configured SQLite connection with foreign keys and row dict access."""
    path = db_path or get_db_path()
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    return dict(row)


def hash_password(password: str) -> str:
    """Hash a plaintext password using salted PBKDF2-HMAC-SHA256."""
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt),
        PBKDF2_ITERATIONS,
    ).hex()
    return f"{salt}${digest}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored salted PBKDF2 hash."""
    try:
        salt, expected_digest = stored_hash.split("$", 1)
        actual_digest = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            bytes.fromhex(salt),
            PBKDF2_ITERATIONS,
        ).hex()
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual_digest, expected_digest)


def _create_user_conn(
    conn: sqlite3.Connection, username: str, password: str
) -> dict[str, Any]:
    now = _utc_now()
    normalized = username.strip().lower()
    cursor = conn.execute(
        """
        INSERT INTO users (username, password_hash, created_at)
        VALUES (?, ?, ?)
        """,
        (normalized, hash_password(password), now),
    )
    row = conn.execute(
        "SELECT id, username, created_at FROM users WHERE id = ?",
        (cursor.lastrowid,),
    ).fetchone()
    return _row_to_dict(row)


def init_db(db_path: Path | None = None, seed: bool = True) -> None:
    """Create users and tasks tables and optionally seed a demo account with tasks."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )

        # Handle an older pre-auth tasks table cleanly if present.
        columns = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(tasks)").fetchall()
        }
        if columns and "user_id" not in columns:
            demo = conn.execute(
                "SELECT id FROM users WHERE username = ?", ("demo",)
            ).fetchone()
            demo_id = (
                demo["id"]
                if demo
                else _create_user_conn(conn, "demo", "demo1234")["id"]
            )
            conn.execute(
                f"ALTER TABLE tasks ADD COLUMN user_id INTEGER NOT NULL DEFAULT {int(demo_id)}"
            )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'todo' CHECK (status IN ('todo', 'in_progress', 'done')),
                priority TEXT NOT NULL DEFAULT 'medium' CHECK (priority IN ('low', 'medium', 'high')),
                category TEXT NOT NULL DEFAULT 'General',
                due_date TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
            """
        )

        if seed:
            user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            if user_count == 0:
                demo_user = _create_user_conn(conn, "demo", "demo1234")
                now = _utc_now()
                for item in SEED_TASKS:
                    conn.execute(
                        """
                        INSERT INTO tasks (user_id, title, description, status, priority, category, due_date, created_at, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            demo_user["id"],
                            item["title"],
                            item["description"],
                            item["status"],
                            item["priority"],
                            item["category"],
                            item["due_date"],
                            now,
                            now,
                        ),
                    )


def create_user(
    username: str, password: str, db_path: Path | None = None
) -> dict[str, Any]:
    """Create a new user account and return safe user metadata."""
    with get_connection(db_path) as conn:
        return _create_user_conn(conn, username, password)


def get_user_by_id(
    user_id: int, db_path: Path | None = None
) -> dict[str, Any] | None:
    """Return safe user fields by ID or None if missing."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT id, username, created_at FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
    return _row_to_dict(row) if row else None


def authenticate_user(
    username: str, password: str, db_path: Path | None = None
) -> dict[str, Any] | None:
    """Validate username and password, returning safe user metadata or None."""
    normalized = username.strip().lower()
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT id, username, password_hash, created_at FROM users WHERE username = ?",
            (normalized,),
        ).fetchone()
    if not row or not verify_password(password, row["password_hash"]):
        return None
    return {"id": row["id"], "username": row["username"], "created_at": row["created_at"]}


def list_tasks(
    user_id: int,
    status: str | None = None,
    priority: str | None = None,
    search: str | None = None,
    sort_by: str = "newest",
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Fetch a user's tasks filtered by status, priority, and text search."""
    clauses: list[str] = ["user_id = ?"]
    params: list[Any] = [user_id]

    if status and status in VALID_STATUSES:
        clauses.append("status = ?")
        params.append(status)

    if priority and priority in VALID_PRIORITIES:
        clauses.append("priority = ?")
        params.append(priority)

    if search:
        term = f"%{search.strip()}%"
        clauses.append("(title LIKE ? OR description LIKE ? OR category LIKE ?)")
        params.extend([term, term, term])

    where_sql = f"WHERE {' AND '.join(clauses)}"

    order_map = {
        "newest": "created_at DESC, id DESC",
        "oldest": "created_at ASC, id ASC",
        "priority": "CASE priority WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, id DESC",
        "due_date": "CASE WHEN due_date IS NULL OR due_date = '' THEN 1 ELSE 0 END, due_date ASC, id DESC",
    }
    order_sql = order_map.get(sort_by, order_map["newest"])

    with get_connection(db_path) as conn:
        rows = conn.execute(
            f"SELECT * FROM tasks {where_sql} ORDER BY {order_sql}",
            params,
        ).fetchall()
    return [_row_to_dict(row) for row in rows]


def get_task(
    task_id: int, user_id: int, db_path: Path | None = None
) -> dict[str, Any] | None:
    """Return a single task owned by user_id, or None if not found."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM tasks WHERE id = ? AND user_id = ?",
            (task_id, user_id),
        ).fetchone()
    return _row_to_dict(row) if row else None


def create_task(
    user_id: int, data: dict[str, Any], db_path: Path | None = None
) -> dict[str, Any]:
    """Insert a new task owned by user_id and return the created record."""
    now = _utc_now()
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO tasks (user_id, title, description, status, priority, category, due_date, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                data["title"],
                data.get("description", ""),
                data.get("status", "todo"),
                data.get("priority", "medium"),
                data.get("category", "General"),
                data.get("due_date"),
                now,
                now,
            ),
        )
        new_id = cursor.lastrowid
        row = conn.execute("SELECT * FROM tasks WHERE id = ?", (new_id,)).fetchone()
    return _row_to_dict(row)


def update_task(
    task_id: int,
    user_id: int,
    updates: dict[str, Any],
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Update allowed fields on a user-owned task and return the updated record."""
    allowed = ("title", "description", "status", "priority", "category", "due_date")
    fields = {k: updates[k] for k in allowed if k in updates}
    if not fields:
        return get_task(task_id, user_id, db_path)

    fields["updated_at"] = _utc_now()
    assignments = ", ".join(f"{col} = ?" for col in fields)
    values = [*fields.values(), task_id, user_id]

    with get_connection(db_path) as conn:
        cursor = conn.execute(
            f"UPDATE tasks SET {assignments} WHERE id = ? AND user_id = ?",
            values,
        )
        if cursor.rowcount == 0:
            return None
        row = conn.execute(
            "SELECT * FROM tasks WHERE id = ? AND user_id = ?",
            (task_id, user_id),
        ).fetchone()
    return _row_to_dict(row)


def delete_task(
    task_id: int, user_id: int, db_path: Path | None = None
) -> bool:
    """Delete a user-owned task by ID. Returns True if a row was removed."""
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            "DELETE FROM tasks WHERE id = ? AND user_id = ?",
            (task_id, user_id),
        )
    return cursor.rowcount > 0


def get_stats(user_id: int, db_path: Path | None = None) -> dict[str, int]:
    """Compute summary task counts for a specific user."""
    today = date.today().isoformat()
    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT
                COUNT(*) AS total,
                COALESCE(SUM(CASE WHEN status = 'todo' THEN 1 ELSE 0 END), 0) AS todo,
                COALESCE(SUM(CASE WHEN status = 'in_progress' THEN 1 ELSE 0 END), 0) AS in_progress,
                COALESCE(SUM(CASE WHEN status = 'done' THEN 1 ELSE 0 END), 0) AS done,
                COALESCE(SUM(CASE WHEN status != 'done' AND due_date IS NOT NULL AND due_date != '' AND due_date < ? THEN 1 ELSE 0 END), 0) AS overdue
            FROM tasks
            WHERE user_id = ?
            """,
            (today, user_id),
        ).fetchone()
    return dict(row)
