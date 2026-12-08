"""Starlette full-stack web application for TaskFlow with signed session cookies."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import sqlite3
import time
from contextlib import asynccontextmanager
from datetime import date
from pathlib import Path
from typing import Any

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
from starlette.templating import Jinja2Templates

from app import database

BASE_DIR = Path(__file__).resolve().parent.parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))
USERNAME_PATTERN = re.compile(r"^[a-zA-Z0-9_-]{3,30}$")

SESSION_COOKIE_NAME = "taskflow_session"
SESSION_MAX_AGE_SECONDS = 60 * 60 * 24 * 7  # 7 days
SESSION_SECRET = os.getenv(
    "TASKFLOW_SECRET_KEY", "taskflow-dev-secret-change-in-prod"
).encode("utf-8")


def _sign_session(user: dict[str, Any]) -> str:
    """Create an HMAC-SHA256 signed session cookie token."""
    payload = {
        "user_id": user["id"],
        "username": user["username"],
        "exp": int(time.time()) + SESSION_MAX_AGE_SECONDS,
    }
    encoded = base64.urlsafe_b64encode(
        json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    sig = hmac.new(SESSION_SECRET, encoded.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{encoded}.{sig}"


def _verify_session(token: str | None) -> dict[str, Any] | None:
    """Verify and decode a signed session cookie token."""
    if not token or "." not in token:
        return None
    try:
        encoded, sig = token.rsplit(".", 1)
        expected_sig = hmac.new(
            SESSION_SECRET, encoded.encode("ascii"), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return None
        payload = json.loads(base64.urlsafe_b64decode(encoded.encode("ascii")))
        if not isinstance(payload, dict):
            return None
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return payload
    except Exception:
        return None


def _set_session_cookie(response: Response, user: dict[str, Any]) -> None:
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=_sign_session(user),
        max_age=SESSION_MAX_AGE_SECONDS,
        path="/",
        httponly=True,
        samesite="lax",
    )


def _clear_session_cookie(response: Response) -> None:
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")


def _validate_auth_payload(payload: Any) -> tuple[str, str, list[str]]:
    """Validate incoming username and password JSON fields."""
    if not isinstance(payload, dict):
        return "", "", ["Request body must be a JSON object."]

    errors: list[str] = []
    username = payload.get("username", "")
    password = payload.get("password", "")

    if not isinstance(username, str) or not USERNAME_PATTERN.match(username.strip()):
        errors.append(
            "Username must be 3-30 characters using letters, numbers, underscores, or hyphens."
        )
    if not isinstance(password, str) or len(password) < 6:
        errors.append("Password must be at least 6 characters.")
    elif len(password) > 128:
        errors.append("Password must be 128 characters or fewer.")

    cleaned_user = username.strip().lower() if isinstance(username, str) else ""
    cleaned_pass = password if isinstance(password, str) else ""
    return cleaned_user, cleaned_pass, errors


def _validate_task_payload(
    payload: Any, *, partial: bool = False
) -> tuple[dict[str, Any], list[str]]:
    """Validate and normalize incoming task JSON data."""
    if not isinstance(payload, dict):
        return {}, ["Request body must be a JSON object."]

    errors: list[str] = []
    cleaned: dict[str, Any] = {}

    if not partial or "title" in payload:
        title = payload.get("title")
        if not isinstance(title, str) or not title.strip():
            errors.append("Title is required and cannot be empty.")
        elif len(title.strip()) > 120:
            errors.append("Title must be 120 characters or fewer.")
        else:
            cleaned["title"] = title.strip()

    if "description" in payload or not partial:
        desc = payload.get("description", "")
        if desc is None:
            desc = ""
        if not isinstance(desc, str):
            errors.append("Description must be text.")
        elif len(desc.strip()) > 1000:
            errors.append("Description must be 1000 characters or fewer.")
        else:
            cleaned["description"] = desc.strip()

    if "status" in payload or not partial:
        status = payload.get("status", "todo")
        if status not in database.VALID_STATUSES:
            errors.append(
                f"Status must be one of: {', '.join(database.VALID_STATUSES)}."
            )
        else:
            cleaned["status"] = status

    if "priority" in payload or not partial:
        priority = payload.get("priority", "medium")
        if priority not in database.VALID_PRIORITIES:
            errors.append(
                f"Priority must be one of: {', '.join(database.VALID_PRIORITIES)}."
            )
        else:
            cleaned["priority"] = priority

    if "category" in payload or not partial:
        category = payload.get("category", "General")
        if category is None or (isinstance(category, str) and not category.strip()):
            cleaned["category"] = "General"
        elif not isinstance(category, str):
            errors.append("Category must be text.")
        elif len(category.strip()) > 40:
            errors.append("Category must be 40 characters or fewer.")
        else:
            cleaned["category"] = category.strip()

    if "due_date" in payload or not partial:
        due_date = payload.get("due_date")
        if due_date in (None, ""):
            cleaned["due_date"] = None
        elif not isinstance(due_date, str):
            errors.append("Due date must be an ISO date string (YYYY-MM-DD).")
        else:
            try:
                date.fromisoformat(due_date)
                cleaned["due_date"] = due_date
            except ValueError:
                errors.append("Due date must use YYYY-MM-DD format.")

    return cleaned, errors


async def _read_json(request: Request) -> tuple[Any, JSONResponse | None]:
    try:
        return await request.json(), None
    except Exception:
        return None, JSONResponse({"error": "Invalid JSON body."}, status_code=400)


def _current_user(request: Request) -> dict[str, Any] | None:
    session_data = _verify_session(request.cookies.get(SESSION_COOKIE_NAME))
    if not session_data:
        return None
    user_id = session_data.get("user_id")
    if not isinstance(user_id, int):
        return None
    return database.get_user_by_id(user_id)


def _require_user(request: Request) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    user = _current_user(request)
    if not user:
        return None, JSONResponse({"error": "Authentication required."}, status_code=401)
    return user, None


async def index(request: Request) -> HTMLResponse:
    """Render the main TaskFlow page."""
    return templates.TemplateResponse(request, "index.html")


async def health(_request: Request) -> JSONResponse:
    """Health check endpoint."""
    return JSONResponse({"status": "ok", "app": "TaskFlow"})


async def api_auth_me(request: Request) -> JSONResponse:
    """Return the currently logged-in user if a valid session cookie exists."""
    user = _current_user(request)
    return JSONResponse({"authenticated": user is not None, "user": user})


async def api_auth_register(request: Request) -> JSONResponse:
    """Register a new user account and sign them in via signed session cookie."""
    payload, err = await _read_json(request)
    if err:
        return err

    username, password, errors = _validate_auth_payload(payload)
    if errors:
        return JSONResponse({"error": "Validation failed", "details": errors}, status_code=400)

    try:
        user = database.create_user(username, password)
    except sqlite3.IntegrityError:
        return JSONResponse(
            {"error": "Username already exists. Please choose another."},
            status_code=409,
        )

    response = JSONResponse({"user": user}, status_code=201)
    _set_session_cookie(response, user)
    return response


async def api_auth_login(request: Request) -> JSONResponse:
    """Authenticate an existing user and issue a signed session cookie."""
    payload, err = await _read_json(request)
    if err:
        return err

    if not isinstance(payload, dict):
        return JSONResponse({"error": "Request body must be a JSON object."}, status_code=400)

    username = payload.get("username", "")
    password = payload.get("password", "")
    if not isinstance(username, str) or not isinstance(password, str) or not username.strip() or not password:
        return JSONResponse(
            {"error": "Username and password are required."},
            status_code=400,
        )

    user = database.authenticate_user(username, password)
    if not user:
        return JSONResponse(
            {"error": "Invalid username or password."},
            status_code=401,
        )

    response = JSONResponse({"user": user})
    _set_session_cookie(response, user)
    return response


async def api_auth_logout(_request: Request) -> JSONResponse:
    """Clear the current user's session cookie."""
    response = JSONResponse({"ok": True})
    _clear_session_cookie(response)
    return response


async def api_stats(request: Request) -> JSONResponse:
    """Return dashboard task summary metrics for the signed-in user."""
    user, err = _require_user(request)
    if err or not user:
        return err  # type: ignore[return-value]
    return JSONResponse(database.get_stats(user["id"]))


async def api_list_tasks(request: Request) -> JSONResponse:
    """Return filtered and sorted tasks owned by the signed-in user."""
    user, err = _require_user(request)
    if err or not user:
        return err  # type: ignore[return-value]

    params = request.query_params
    tasks = database.list_tasks(
        user_id=user["id"],
        status=params.get("status"),
        priority=params.get("priority"),
        search=params.get("search"),
        sort_by=params.get("sort", "newest"),
    )
    return JSONResponse({"tasks": tasks, "stats": database.get_stats(user["id"])})


async def api_create_task(request: Request) -> JSONResponse:
    """Create a new task for the signed-in user."""
    user, err = _require_user(request)
    if err or not user:
        return err  # type: ignore[return-value]

    payload, read_err = await _read_json(request)
    if read_err:
        return read_err

    cleaned, errors = _validate_task_payload(payload, partial=False)
    if errors:
        return JSONResponse({"error": "Validation failed", "details": errors}, status_code=400)

    task = database.create_task(user["id"], cleaned)
    return JSONResponse(
        {"task": task, "stats": database.get_stats(user["id"])},
        status_code=201,
    )


async def api_get_task(request: Request) -> JSONResponse:
    """Fetch a single task owned by the signed-in user."""
    user, err = _require_user(request)
    if err or not user:
        return err  # type: ignore[return-value]

    task_id = int(request.path_params["task_id"])
    task = database.get_task(task_id, user["id"])
    if not task:
        return JSONResponse({"error": "Task not found."}, status_code=404)
    return JSONResponse({"task": task})


async def api_update_task(request: Request) -> JSONResponse:
    """Update an existing task owned by the signed-in user."""
    user, err = _require_user(request)
    if err or not user:
        return err  # type: ignore[return-value]

    task_id = int(request.path_params["task_id"])
    if not database.get_task(task_id, user["id"]):
        return JSONResponse({"error": "Task not found."}, status_code=404)

    payload, read_err = await _read_json(request)
    if read_err:
        return read_err

    cleaned, errors = _validate_task_payload(payload, partial=True)
    if errors:
        return JSONResponse({"error": "Validation failed", "details": errors}, status_code=400)

    task = database.update_task(task_id, user["id"], cleaned)
    return JSONResponse({"task": task, "stats": database.get_stats(user["id"])})


async def api_delete_task(request: Request) -> JSONResponse:
    """Delete a task owned by the signed-in user."""
    user, err = _require_user(request)
    if err or not user:
        return err  # type: ignore[return-value]

    task_id = int(request.path_params["task_id"])
    deleted = database.delete_task(task_id, user["id"])
    if not deleted:
        return JSONResponse({"error": "Task not found."}, status_code=404)
    return JSONResponse({"deleted": True, "stats": database.get_stats(user["id"])})


@asynccontextmanager
async def lifespan(_app: Starlette):
    """Initialize SQLite schema on startup."""
    database.init_db()
    yield


routes = [
    Route("/", endpoint=index, methods=["GET"]),
    Route("/api/health", endpoint=health, methods=["GET"]),
    Route("/api/auth/me", endpoint=api_auth_me, methods=["GET"]),
    Route("/api/auth/register", endpoint=api_auth_register, methods=["POST"]),
    Route("/api/auth/login", endpoint=api_auth_login, methods=["POST"]),
    Route("/api/auth/logout", endpoint=api_auth_logout, methods=["POST"]),
    Route("/api/stats", endpoint=api_stats, methods=["GET"]),
    Route("/api/tasks", endpoint=api_list_tasks, methods=["GET"]),
    Route("/api/tasks", endpoint=api_create_task, methods=["POST"]),
    Route("/api/tasks/{task_id:int}", endpoint=api_get_task, methods=["GET"]),
    Route("/api/tasks/{task_id:int}", endpoint=api_update_task, methods=["PATCH", "PUT"]),
    Route("/api/tasks/{task_id:int}", endpoint=api_delete_task, methods=["DELETE"]),
    Mount("/static", app=StaticFiles(directory=str(BASE_DIR / "static")), name="static"),
]

app = Starlette(debug=False, routes=routes, lifespan=lifespan)
