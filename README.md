# TaskFlow — Python Full-Stack Task Manager

A clean, lightweight full-stack Python web application built with **Starlette**, **Uvicorn**, **Jinja2**, **SQLite**, and a responsive vanilla **HTML/CSS/JavaScript** frontend—featuring per-user **authentication**, **hashed passwords**, and **signed session cookies**.

## Features

- **User Authentication & Isolation**:
  - Register & login with salted **PBKDF2-HMAC-SHA256** password hashes (`hashlib.pbkdf2_hmac`)
  - Signed HTTP-only session cookies (`HMAC-SHA256` via Python's built-in `hmac` & `hashlib`)
  - `user_id` foreign key on `tasks` so each user can only access and manage their own tasks
  - Starter demo account (`demo` / `demo1234`) seeded on first launch
- **Full CRUD REST API**: Create, read, update, and delete tasks via JSON endpoints.
- **SQLite Persistence**: Automatic schema initialization (`taskflow.db`) with foreign-key enforcement.
- **Interactive Dashboard**:
  - Live summary cards (Total, To Do, In Progress, Completed, Overdue)
  - Status tabs, priority filter, text search, and sorting
  - Quick inline status updates and modal create/edit form with validation
- **Automated Tests**: Unit and ASGI integration tests covering auth, user isolation, and CRUD using Python's built-in `unittest`.

## Tech Stack

- **Backend**: Python 3.11+, Starlette, Uvicorn, Jinja2
- **Database**: SQLite (`sqlite3` standard library)
- **Frontend**: HTML5, CSS3, Vanilla JavaScript (`fetch` API)
- **Testing**: `unittest`

## Project Structure

```text
.
├── app/
│   ├── __init__.py
│   ├── database.py      # SQLite schema, password hashing, user-scoped CRUD & stats
│   └── main.py          # Starlette routes, session middleware, validation, templates
├── static/
│   ├── app.js           # Auth + dashboard state management and REST API calls
│   └── styles.css       # Responsive layout and component styles
├── templates/
│   └── index.html       # Auth view and TaskFlow dashboard UI
├── tests/
│   └── test_app.py      # Database unit tests, auth isolation & API integration tests
├── requirements.txt
└── run.py               # Local dev server entry point
```

## Getting Started

### 1. Install Dependencies

```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Run the Application

```bash
python run.py
```

Open `http://127.0.0.1:8000` in your browser. You can either click **Fill demo credentials** (`demo` / `demo1234`) or switch to **Create Account** to register a new user.

### 3. Run Automated Tests

```bash
python -m unittest discover -s tests -v
```

## REST API Endpoints

| Method | Endpoint | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/` | Public | Render the TaskFlow UI |
| `GET` | `/api/health` | Public | Health check |
| `GET` | `/api/auth/me` | Public | Check current session user |
| `POST` | `/api/auth/register` | Public | Create user account & sign in |
| `POST` | `/api/auth/login` | Public | Verify credentials & set session cookie |
| `POST` | `/api/auth/logout` | Public | Clear session cookie |
| `GET` | `/api/stats` | Required | Get signed-in user's task counts |
| `GET` | `/api/tasks` | Required | List signed-in user's tasks (`status`, `priority`, `search`, `sort`) |
| `POST` | `/api/tasks` | Required | Create a task for the signed-in user |
| `GET` | `/api/tasks/{id}` | Required | Get a task owned by the signed-in user |
| `PATCH` / `PUT` | `/api/tasks/{id}` | Required | Update a task owned by the signed-in user |
| `DELETE` | `/api/tasks/{id}` | Required | Delete a task owned by the signed-in user |
