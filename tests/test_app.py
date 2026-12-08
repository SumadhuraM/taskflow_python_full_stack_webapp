"""Automated tests for TaskFlow database layer, auth, and ASGI HTTP endpoints."""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import unittest
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from app import database
from app.main import BASE_DIR, app


def _run_coro(coro: Any) -> Any:
    """Drive a pure async coroutine to completion without creating OS event-loop pipes."""
    try:
        while True:
            coro.send(None)
    except StopIteration as exc:
        return exc.value


async def _call_asgi(
    method: str,
    path: str,
    *,
    query: dict[str, str] | None = None,
    json_body: Any = None,
    cookies: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], dict[str, str], bytes]:
    """Invoke the Starlette ASGI app directly and return status, headers, cookies, and body."""
    body_bytes = b""
    req_headers: list[tuple[bytes, bytes]] = []
    if json_body is not None:
        body_bytes = json.dumps(json_body).encode("utf-8")
        req_headers.append((b"content-type", b"application/json"))
        req_headers.append((b"content-length", str(len(body_bytes)).encode("ascii")))

    if cookies:
        cookie_str = "; ".join(f"{k}={v}" for k, v in cookies.items())
        req_headers.append((b"cookie", cookie_str.encode("latin1")))

    query_string = urlencode(query).encode("ascii") if query else b""
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": query_string,
        "headers": req_headers,
        "client": ("127.0.0.1", 50000),
        "server": ("127.0.0.1", 8000),
    }

    sent_body = False

    async def receive() -> dict[str, Any]:
        nonlocal sent_body
        if not sent_body:
            sent_body = True
            return {"type": "http.request", "body": body_bytes, "more_body": False}
        return {"type": "http.disconnect"}

    status_code = 500
    response_headers: dict[str, str] = {}
    set_cookies: dict[str, str] = {}
    chunks: list[bytes] = []

    async def send(message: dict[str, Any]) -> None:
        nonlocal status_code
        if message["type"] == "http.response.start":
            status_code = message["status"]
            for raw_k, raw_v in message["headers"]:
                key = raw_k.decode("latin1").lower()
                val = raw_v.decode("latin1")
                response_headers[key] = val
                if key == "set-cookie":
                    parsed = SimpleCookie()
                    parsed.load(val)
                    for cname, morsel in parsed.items():
                        set_cookies[cname] = morsel.value
        elif message["type"] == "http.response.body":
            chunks.append(message.get("body", b""))

    await app(scope, receive, send)
    return status_code, response_headers, set_cookies, b"".join(chunks)


def request_asgi(
    method: str,
    path: str,
    *,
    query: dict[str, str] | None = None,
    json_body: Any = None,
    cookies: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], dict[str, str], bytes]:
    """Synchronous wrapper around _call_asgi."""
    return _run_coro(
        _call_asgi(method, path, query=query, json_body=json_body, cookies=cookies)
    )


class DatabaseTests(unittest.TestCase):
    """Unit tests for password hashing, user isolation, and SQLite CRUD."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test.db"
        database.init_db(db_path=self.db_path, seed=False)
        self.alice = database.create_user("alice", "secret123", db_path=self.db_path)
        self.bob = database.create_user("bob", "secret456", db_path=self.db_path)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_password_hashing_and_user_auth(self) -> None:
        hashed = database.hash_password("mypassword")
        self.assertTrue(database.verify_password("mypassword", hashed))
        self.assertFalse(database.verify_password("wrongpass", hashed))

        authed = database.authenticate_user("ALICE", "secret123", db_path=self.db_path)
        self.assertIsNotNone(authed)
        self.assertEqual(authed["id"], self.alice["id"])
        self.assertIsNone(
            database.authenticate_user("alice", "badpass", db_path=self.db_path)
        )

        with self.assertRaises(sqlite3.IntegrityError):
            database.create_user("alice", "another123", db_path=self.db_path)

    def test_user_scoped_crud_and_isolation(self) -> None:
        created = database.create_task(
            self.alice["id"],
            {
                "title": "Alice private task",
                "description": "Only Alice owns this",
                "status": "todo",
                "priority": "high",
                "category": "Auth",
                "due_date": "2026-12-01",
            },
            db_path=self.db_path,
        )
        self.assertEqual(created["user_id"], self.alice["id"])

        # Bob cannot read, update, or delete Alice's task.
        self.assertIsNone(database.get_task(created["id"], self.bob["id"], db_path=self.db_path))
        self.assertIsNone(
            database.update_task(
                created["id"], self.bob["id"], {"status": "done"}, db_path=self.db_path
            )
        )
        self.assertFalse(database.delete_task(created["id"], self.bob["id"], db_path=self.db_path))

        # Alice can read, update, and delete her task.
        updated = database.update_task(
            created["id"],
            self.alice["id"],
            {"status": "done", "priority": "low"},
            db_path=self.db_path,
        )
        self.assertEqual(updated["status"], "done")
        self.assertTrue(database.delete_task(created["id"], self.alice["id"], db_path=self.db_path))

    def test_filters_and_stats_per_user(self) -> None:
        database.create_task(
            self.alice["id"],
            {
                "title": "Overdue report",
                "status": "todo",
                "priority": "high",
                "category": "Ops",
                "due_date": "2020-01-01",
            },
            db_path=self.db_path,
        )
        database.create_task(
            self.alice["id"],
            {
                "title": "UI polish",
                "status": "in_progress",
                "priority": "medium",
                "category": "Frontend",
                "due_date": None,
            },
            db_path=self.db_path,
        )
        database.create_task(
            self.bob["id"],
            {
                "title": "Bob task",
                "status": "done",
                "priority": "low",
                "category": "Release",
                "due_date": "2020-01-01",
            },
            db_path=self.db_path,
        )

        alice_stats = database.get_stats(self.alice["id"], db_path=self.db_path)
        self.assertEqual(
            alice_stats,
            {"total": 2, "todo": 1, "in_progress": 1, "done": 0, "overdue": 1},
        )
        bob_stats = database.get_stats(self.bob["id"], db_path=self.db_path)
        self.assertEqual(
            bob_stats,
            {"total": 1, "todo": 0, "in_progress": 0, "done": 1, "overdue": 0},
        )


class ApiIntegrationTests(unittest.TestCase):
    """End-to-end HTTP tests covering authentication and task endpoints."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "api_test.db"
        self.prev_db_env = os.environ.get("TASKFLOW_DB_PATH")
        os.environ["TASKFLOW_DB_PATH"] = str(self.db_path)
        database.init_db(seed=True)

    def tearDown(self) -> None:
        if self.prev_db_env is None:
            os.environ.pop("TASKFLOW_DB_PATH", None)
        else:
            os.environ["TASKFLOW_DB_PATH"] = self.prev_db_env
        self.temp_dir.cleanup()

    def test_public_routes_and_unauthenticated_protection(self) -> None:
        status, _, _, body = request_asgi("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"TaskFlow", body)
        self.assertTrue((BASE_DIR / "static" / "styles.css").is_file())
        self.assertTrue((BASE_DIR / "static" / "app.js").is_file())

        health_status, _, _, health_body = request_asgi("GET", "/api/health")
        self.assertEqual(health_status, 200)
        self.assertEqual(json.loads(health_body)["status"], "ok")

        me_status, _, _, me_body = request_asgi("GET", "/api/auth/me")
        self.assertEqual(me_status, 200)
        self.assertFalse(json.loads(me_body)["authenticated"])

        unauth_tasks, _, _, _ = request_asgi("GET", "/api/tasks")
        self.assertEqual(unauth_tasks, 401)
        unauth_stats, _, _, _ = request_asgi("GET", "/api/stats")
        self.assertEqual(unauth_stats, 401)

    def test_register_login_crud_isolation_and_logout(self) -> None:
        # Invalid registration fails validation.
        bad_reg, _, _, _ = request_asgi(
            "POST",
            "/api/auth/register",
            json_body={"username": "a", "password": "123"},
        )
        self.assertEqual(bad_reg, 400)

        # Register Alice and obtain signed session cookie.
        reg_status, _, alice_cookies, reg_body = request_asgi(
            "POST",
            "/api/auth/register",
            json_body={"username": "alice_dev", "password": "password123"},
        )
        self.assertEqual(reg_status, 201)
        self.assertIn("taskflow_session", alice_cookies)
        self.assertEqual(json.loads(reg_body)["user"]["username"], "alice_dev")

        # Duplicate username returns 409 Conflict.
        dup_status, _, _, _ = request_asgi(
            "POST",
            "/api/auth/register",
            json_body={"username": "alice_dev", "password": "password123"},
        )
        self.assertEqual(dup_status, 409)

        # Invalid task payload returns 400.
        bad_task, _, _, _ = request_asgi(
            "POST",
            "/api/tasks",
            json_body={"title": "   ", "priority": "urgent"},
            cookies=alice_cookies,
        )
        self.assertEqual(bad_task, 400)

        # Alice creates a task.
        create_status, _, _, create_body = request_asgi(
            "POST",
            "/api/tasks",
            json_body={
                "title": "API integration test task",
                "description": "Verify CRUD + auth round trip",
                "priority": "high",
                "category": "QA",
                "due_date": "2026-12-15",
            },
            cookies=alice_cookies,
        )
        self.assertEqual(create_status, 201)
        task_id = json.loads(create_body)["task"]["id"]

        # Register Bob and verify he cannot see or mutate Alice's task.
        bob_status, _, bob_cookies, _ = request_asgi(
            "POST",
            "/api/auth/register",
            json_body={"username": "bob_dev", "password": "password123"},
        )
        self.assertEqual(bob_status, 201)

        bob_get, _, _, _ = request_asgi(
            "GET", f"/api/tasks/{task_id}", cookies=bob_cookies
        )
        self.assertEqual(bob_get, 404)
        bob_del, _, _, _ = request_asgi(
            "DELETE", f"/api/tasks/{task_id}", cookies=bob_cookies
        )
        self.assertEqual(bob_del, 404)

        # Alice updates and deletes her own task.
        patch_status, _, _, patch_body = request_asgi(
            "PATCH",
            f"/api/tasks/{task_id}",
            json_body={"status": "done"},
            cookies=alice_cookies,
        )
        self.assertEqual(patch_status, 200)
        self.assertEqual(json.loads(patch_body)["task"]["status"], "done")

        del_status, _, _, _ = request_asgi(
            "DELETE", f"/api/tasks/{task_id}", cookies=alice_cookies
        )
        self.assertEqual(del_status, 200)

        # Wrong password login returns 401; demo user login succeeds.
        bad_login, _, _, _ = request_asgi(
            "POST",
            "/api/auth/login",
            json_body={"username": "demo", "password": "wrongpassword"},
        )
        self.assertEqual(bad_login, 401)

        demo_login, _, demo_cookies, _ = request_asgi(
            "POST",
            "/api/auth/login",
            json_body={"username": "demo", "password": "demo1234"},
        )
        self.assertEqual(demo_login, 200)

        demo_tasks, _, _, demo_body = request_asgi(
            "GET", "/api/tasks", cookies=demo_cookies
        )
        self.assertEqual(demo_tasks, 200)
        self.assertEqual(len(json.loads(demo_body)["tasks"]), 4)

        # Logout clears session cookie.
        logout_status, _, cleared_cookies, _ = request_asgi(
            "POST", "/api/auth/logout", cookies=demo_cookies
        )
        self.assertEqual(logout_status, 200)
        after_logout, _, _, _ = request_asgi(
            "GET", "/api/tasks", cookies=cleared_cookies
        )
        self.assertEqual(after_logout, 401)


if __name__ == "__main__":
    unittest.main()
