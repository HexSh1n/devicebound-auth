# Dual Token Auth Service (DTAS)

A lightweight, standalone authentication and session management service built with **FastAPI**, implementing a dual-token architecture (**stateless JWT Access Tokens** + **stateful Refresh Tokens**) with strict security guarantees.

## Key Security Features

- **Dual-Token Architecture**
  - **Access Token (Stateless JWT, 15 min):** Signed with `PyJWT` (`sub`, `role`, `jti`, `iat`, `exp`) and verified locally without database lookups.
  - **Refresh Token (Stateful, 7–30 days):** Cryptographically secure random token (`secrets.token_urlsafe`); only its **SHA-256 hash** is stored in the database.
- **Token Rotation:** Every `/auth/refresh` call revokes the used refresh token and issues a fresh Access + Refresh pair within the same `family_id`.
- **Reuse Detection (Theft Detection):** Reusing an already revoked refresh token flags the session as compromised and immediately revokes all active sessions for that user.
- **Race Condition Protection:** Token rotation is executed atomically (`BEGIN IMMEDIATE` + conditional `UPDATE ... WHERE is_revoked = 0` with `rowcount` check) to prevent concurrent refresh requests from spawning multiple valid token branches.
- **Device Binding:** Refresh tokens are bound to the client's `User-Agent` and IP address.
- **Password Security:** Passwords are hashed using **Argon2** (`argon2-cffi`).
- **Session Management:** Inspect active sessions across devices and revoke individual sessions or all sessions at once.

## Tech Stack

- **Python 3.11+**
- **FastAPI** & **Pydantic v2** (`pydantic-settings`)
- **PyJWT** & **argon2-cffi**
- **SQLite** (`aiosqlite`) for MVP → **Redis** (planned for production sessions & native TTL)
- **pytest** + **httpx** (`AsyncClient`) for security & integration testing

## Project Structure

```text
DualTokenAuth/
├── config.py          # Environment configuration via pydantic-settings
├── security.py        # Argon2 password hashing, JWT encode/decode, SHA-256 token hashing
├── db.py              # Async SQLite schema & atomic token/session operations
├── schemas.py         # Pydantic v2 request/response schemas
├── main.py            # FastAPI application and auth endpoints
└── tests/
    ├── conftest.py    # Isolated temporary SQLite DB & httpx AsyncClient fixture
    └── test_auth.py   # Security & integration edge-case test suite
```

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/auth/register` | Register a new user |
| `POST` | `/auth/login` | Authenticate and issue Access + Refresh token pair |
| `POST` | `/auth/refresh` | Rotate refresh token (with Device Binding & Reuse Detection) |
| `POST` | `/auth/logout` | Revoke the current session |
| `GET` | `/auth/sessions` | List all active sessions for the current user |
| `DELETE` | `/auth/sessions/{session_id}` | Revoke a specific session (owner-verified) |
| `DELETE` | `/auth/sessions` | Revoke all active sessions for the current user |

## Getting Started

### 1. Clone and create a virtual environment

```bash
git clone https://github.com/HexSh1n/DualTokenAuth.git
cd DualTokenAuth
python -m venv .venv
```

Activate the virtual environment:
- **Windows (PowerShell):** `.venv\Scripts\Activate.ps1`
- **Linux/macOS:** `source .venv/bin/activate`

### 2. Install dependencies

```bash
pip install fastapi uvicorn pydantic-settings email-validator pyjwt argon2-cffi aiosqlite pytest pytest-asyncio httpx
```

### 3. Configure environment variables

Create a `.env` file in the project root:

```env
SECRET=your-256-bit-random-secret
ALGORITHM=HS256
ACCESS_TOKEN_EXPIRE_MINUTES=15
REFRESH_TOKEN_EXPIRE_DAYS=7
DB_PATH=auth.db
```

Generate a strong secret key:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

### 4. Run the server

```bash
uvicorn main:app --reload
```

Interactive API docs will be available at `http://127.0.0.1:8000/docs`.

## Running Tests

Run the integration and security test suite:

```bash
pytest -v
```

The suite covers JWT tampering (`alg: none`, expired/missing claims, forged signatures), token rotation chains, cross-device Reuse Detection, Device Binding mismatch revocation, session IDOR protection, and concurrent refresh race conditions.
