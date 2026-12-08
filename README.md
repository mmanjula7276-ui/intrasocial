# IntraSocial — LAN-Based Internal Social Media Platform

**IntraSocial** is a local-network (LAN) internal social media and encrypted team communication platform built with Python, FastAPI, SQLite, **X25519 + AES-256-GCM** end-to-end encryption, and a responsive, mobile-friendly Streamlit web interface.

---

## Key Features

- **Social Feed & Post Management**:
  - Create posts with titles, body text, tags, and moderator/admin pin support.
  - Edit posts inline (post owner and administrators only) with preserved creation metadata and `updated_at` tracking.
  - Like/unlike posts and delete posts with role-based permissions.
  - Lazy cursor-paginated feed loading (`Load More Posts`) powered by Python generators.
- **Comment Management & Moderation**:
  - Add threaded comments to any post.
  - Edit your own comments inline with an `Edited` indicator while preserving original author and creation timestamp.
  - Delete comments with explicit confirmation (comment owner, moderators, and administrators) and real-time comment count updates.
- **End-to-End Encrypted Direct Messaging (E2EE)**:
  - Each user generates an **X25519** key pair; private keys are encrypted client-side with a password-derived **AES-256-GCM** key wrap.
  - Messages are encrypted locally using **X25519 ECDH + HKDF-SHA256 + AES-256-GCM** before leaving the client.
  - The SQLite database and REST API store ciphertext and nonces only—never plaintext message bodies.
  - Built-in public key fingerprint verification and server ciphertext inspector.
- **LAN Directory & Role-Based Access Control (RBAC)**:
  - Searchable colleague directory with departments, titles, bios, and key fingerprints.
  - Administrator controls for assigning roles (`member`, `moderator`, `admin`) and activating/deactivating accounts.
- **External Integrations (Async I/O)**:
  - Register external JSON feed endpoints and poll all configured sources concurrently with `asyncio.gather` and `httpx.AsyncClient`.
  - Ingest external webhook events directly into the internal feed.
- **Mobile-Friendly, Professional UI**:
  - Clean responsive layout, touch-friendly controls, top navigation bar, zero emojis, and automatic LAN IP discovery for instant access from phones and laptops on the same Wi-Fi/LAN.

---

## Architecture Overview

```mermaid
flowchart LR
    Client["LAN Desktop / Mobile Browser"] -->|"HTTP :8501 (0.0.0.0)"| UI["Streamlit Web UI"]
    UI -->|"Async HTTP (asyncio.gather + httpx)"| API["FastAPI REST API (:8000)"]
    UI -->|"Client Crypto (X25519 + AES-256-GCM)"| Crypto["E2EE Security Module"]
    API --> Auth["Decorators & RBAC Layer"]
    API --> Services["OOP Domain & Generator Services"]
    Services --> DB["SQLite Database (WAL Mode)"]
    API -->|"Concurrent Async Fetch"| Ext["External JSON / Webhook Sources"]
```

---

## Python Concepts Implemented

| Concept | Module(s) | Details |
| :--- | :--- | :--- |
| **OOP** | `app/models/domain.py` | `User`, `Post`, `Comment`, `Message`, and `Role` classes with validation, encapsulation, permission methods (`can_edit`, `can_delete`, `can_moderate`), and SQLite row hydration. |
| **Decorators** | `app/core/decorators.py` | `@require_auth`, `@require_role`, `@require_owner_or_admin`, and `@audit_action` enforcing authentication, RBAC, ownership, and structured audit logging. |
| **Generators** | `app/services/feed_service.py`, `app/services/message_service.py` | `stream_feed_batches`, `iter_feed_posts`, and `stream_thread_batches` using `yield` for memory-efficient lazy cursor pagination. |
| **Async I/O** | `app/services/async_client.py`, `app/services/integration_service.py` | `IntraSocialAsyncClient.fetch_dashboard_bundle` and `IntegrationService.fetch_all_concurrently` running concurrent HTTP requests with `asyncio.gather` and `httpx.AsyncClient`. |
| **REST API** | `app/api/` | Versioned FastAPI `/api/v1` endpoints with Pydantic schemas, centralized error mapping, CORS, and OpenAPI docs at `/docs`. |
| **Streamlit UI** | `app/ui/streamlit_app.py`, `app/ui/styles.py` | Multi-view interactive web interface with custom responsive CSS and client-side E2EE key management. |

---

## Security & Authorization Model

- **Password Hashing**: `PBKDF2-HMAC-SHA256` (310,000 iterations, 16-byte per-user salt, constant-time comparison).
- **Session Tokens**: HMAC-SHA256 signed expiring bearer tokens (`payload.signature`) validated on every protected endpoint.
- **Direct Message E2EE**: X25519 ECDH key agreement + HKDF-SHA256 key derivation + AES-256-GCM authenticated encryption with per-message random 96-bit nonces and conversation AAD.
- **Permission Matrix**:
  - **Edit Post**: Post owner or `admin`
  - **Delete Post**: Post owner, `moderator`, or `admin`
  - **Edit Comment**: Comment owner only
  - **Delete Comment**: Comment owner, `moderator`, or `admin`
  - **Role & Account Management**: `admin` only

---

## Project Structure

```text
.
├── app/
│   ├── api/
│   │   ├── deps.py                 # Bearer auth dependency & service container
│   │   ├── main.py                 # FastAPI app factory & exception handlers
│   │   ├── routes_auth.py          # /api/v1/auth/*
│   │   ├── routes_integrations.py  # /api/v1/integrations/* & /api/v1/health
│   │   ├── routes_messages.py      # /api/v1/messages/*
│   │   ├── routes_posts.py         # /api/v1/posts/* & comments
│   │   └── routes_users.py         # /api/v1/users/*
│   ├── core/
│   │   ├── decorators.py           # Auth, RBAC, ownership, and audit decorators
│   │   └── security.py             # Hashing, signed tokens, X25519 + AES-GCM
│   ├── db/
│   │   └── database.py             # SQLite WAL manager, migrations, seed data
│   ├── models/
│   │   ├── domain.py               # OOP domain classes
│   │   └── schemas.py              # Pydantic request schemas
│   ├── services/
│   │   ├── async_client.py         # Concurrent UI dashboard fetcher
│   │   ├── auth_service.py         # Auth, directory, profile, and RBAC logic
│   │   ├── feed_service.py         # Generator feed, post/comment CRUD
│   │   ├── integration_service.py  # Async external integrations & webhooks
│   │   └── message_service.py      # Ciphertext-only DM storage & streaming
│   ├── ui/
│   │   ├── streamlit_app.py        # Interactive Streamlit web interface
│   │   └── styles.py               # Responsive mobile-friendly CSS
│   └── config.py                   # Configuration & LAN IP detection
├── tests/
│   ├── test_api_end_to_end.py
│   ├── test_crypto_and_e2ee.py
│   ├── test_generators_and_async.py
│   ├── test_oop_and_decorators.py
│   └── test_ui_streamlit_app.py
├── .gitignore
├── README.md
├── requirements.txt
└── run.py                          # Unified FastAPI + Streamlit launcher
```

---

## Setup & Running Instructions

### Prerequisites
- Python 3.11+

### Windows (CMD)

```cmd
:: 1. Create and activate virtual environment (one-time)
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt

:: 2. Start both FastAPI REST API and Streamlit UI (bound to 0.0.0.0)
.venv\Scripts\python.exe run.py
```

### Windows (PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe run.py
```

### Linux / macOS

```bash
python3 -m venv .venv
./.venv/bin/python -m pip install -r requirements.txt
./.venv/bin/python run.py
```

### Separate Terminals (Optional)

```cmd
.venv\Scripts\python.exe -m uvicorn app.api.main:app --host 0.0.0.0 --port 8000
.venv\Scripts\python.exe -m streamlit run app/ui/streamlit_app.py --server.address 0.0.0.0 --server.port 8501
```

### Access URLs
- **Local Web UI**: `http://127.0.0.1:8501`
- **LAN Web UI** (mobile/laptops on same network): `http://<LAN-IP>:8501` (printed at startup)
- **REST API Interactive Docs**: `http://127.0.0.1:8000/docs`

> Note: On Windows, if other devices on your LAN cannot reach port `8501`, allow Python through Windows Defender Firewall for your Private network.

---

## Seeded Demo Accounts

| Username | Password | Role | Department |
| :--- | :--- | :--- | :--- |
| `admin` | `AdminPass123!` | Administrator | IT & Security |
| `priya` | `PriyaPass123!` | Moderator | Product |
| `alex` | `AlexPass123!` | Member | Engineering |

---

## REST API Reference (`/api/v1`)

| Area | Endpoints |
| :--- | :--- |
| **Auth** | `POST /auth/register`, `POST /auth/login`, `GET /auth/key-bundle` |
| **Users** | `GET /users/me`, `PATCH /users/me`, `GET /users`, `GET /users/{user_id}`, `PATCH /users/{user_id}/role` |
| **Posts** | `GET /posts`, `POST /posts`, `PATCH /posts/{post_id}`, `DELETE /posts/{post_id}`, `POST /posts/{post_id}/like` |
| **Comments** | `GET /posts/{post_id}/comments`, `POST /posts/{post_id}/comments`, `PATCH /posts/{post_id}/comments/{comment_id}`, `DELETE /posts/{post_id}/comments/{comment_id}` |
| **E2EE Messages** | `POST /messages`, `GET /messages/unread`, `GET /messages/thread/{peer_id}` |
| **Integrations & Health** | `GET /health`, `GET /integrations`, `POST /integrations`, `DELETE /integrations/{integration_id}`, `POST /integrations/fetch`, `POST /integrations/webhook` |

---

## Running Tests

```cmd
.venv\Scripts\python.exe -m pytest -v
```

The test suite covers OOP domain validation, access-control decorators, PBKDF2/token/E2EE cryptography, generator feed pagination, `asyncio.gather` concurrent fetching, end-to-end REST API workflows with restart persistence, and live Streamlit UI verification via `AppTest`.
