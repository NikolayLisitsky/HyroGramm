# Stage 5 — PostgreSQL registration and authentication

## Design

Server uses the Qt HTTP Server and Qt SQL (QPSQL driver). Central PostgreSQL stores
only registered accounts, their **PBKDF2-HMAC-SHA256 hashes**, and hashed short-lived login
session tokens. No message plaintext, message ciphertext, private DH material,
password plaintext, or symmetric keys are written to the database.

The `server/sql/001_auth.sql` schema is copied to `build/001_auth.sql` by CMake.
On server startup it runs inside a SQL transaction; the statements use
`IF NOT EXISTS` for a newly created database. It is not a general-purpose
schema migration engine and does not alter existing incompatible tables.

`users` fields:
- `id`: server-assigned integer primary key
- `login`: unique lowercase ASCII identifier, 3–32 chars
- `password_hash`: собственный PBKDF2-HMAC-SHA256 (`$hyro-pbkdf2-sha256$v1$150000$<salt-hex>$<hash-hex>`, соль 16 байт)
- `created_at`: UTC-aware creation timestamp

`auth_sessions` fields:
- `id`, `user_id`: session ID and foreign key
- `token_hash`: SHA-256 of a random 32-byte token, **not** the bearer token itself
- `created_at`, `expires_at`: UTC-aware timestamps, lifetime 24 h

The server uses prepared SQL statements with parameter binding. It listens on
`127.0.0.1:8080` only. This first HTTP API is **local-development only**.

## MSYS2 UCRT64 packages

Run in **MSYS2 UCRT64** terminal:

```bash
pacman -S --needed mingw-w64-ucrt-x86_64-qt6-base \
  mingw-w64-ucrt-x86_64-qt6-httpserver \
  mingw-w64-ucrt-x86_64-qt6-websockets \
```

The Qt SQL QPSQL driver must be available at runtime. You can inspect the
database drivers with the server's startup error; `QPSQL` must appear.
Place `C:\msys64\ucrt64\bin` first in PATH so Qt/plugins and GCC match.

## Create a dedicated database and role (PostgreSQL 18)

In PowerShell, launch psql (adjust path if necessary):

```powershell
& 'C:\Program Files\PostgreSQL\18\bin\psql.exe' -U postgres -h 127.0.0.1 -d postgres
```

At the psql prompt, execute each command separately:

```sql
CREATE ROLE hyrogramm_app LOGIN;
CREATE DATABASE hyrogramm OWNER hyrogramm_app;
```

Then securely set the role password with psql's interactive command:

```text
\password hyrogramm_app
```

This avoids putting the password into saved SQL history. Leave with `\q`.
If the role or database already exists, do not recreate them.

## Configure connection without committing secrets

In PowerShell (in project directory), set the current process's environment:

```powershell
$env:Path = 'C:\msys64\ucrt64\bin;' + $env:Path
$env:HYRO_DB_HOST = '127.0.0.1'
$env:HYRO_DB_PORT = '5432'
$env:HYRO_DB_NAME = 'hyrogramm'
$env:HYRO_DB_USER = 'hyrogramm_app'
$secret = Read-Host 'Password for hyrogramm_app' -AsSecureString
$ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secret)
try { $env:HYRO_DB_PASSWORD = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr) }
finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
```

Environment variables are suitable for this **local prototype only**; they
can be read by sufficiently privileged processes. A later deployment will need
secret storage and rotation. Never send actual passwords to a chat or commit
`.env` files into the repository.

Build:

```powershell
cmake -S . -B build -G 'MinGW Makefiles' -DCMAKE_PREFIX_PATH='C:/msys64/ucrt64' -DHYROGRAMM_BUILD_APPS=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

Expected: five existing cryptographic CTest cases plus `HyroAuthSecurityTest`
(6/6). This is not a database integration test.

Start `HyroGrammServer` in the same PowerShell. Do not leave the previous
server instance running on port 8080.

```powershell
.\build\HyroGrammServer.exe
```

Open a second PowerShell and run:

```powershell
.\scripts\auth_smoke.ps1
```

The script checks registration, login, token-authenticated profile, logout,
then rejects the revoked token. It generates a test account; it will remain
in the database until manually deleted. Don't use production credentials.

## Routes

| Method | Path | Body/Authorization | Response |
|---|---|---|---|
| `GET` | `/health` | — | `{"status":"ok"}` |
| `POST` | `/api/auth/register` | `{"login":"alice","password":"..."}` | `201` / user info |
| `POST` | `/api/auth/login` | same JSON | `200` / opaque token, 24-hour expiry |
| `GET` | `/api/auth/me` | `Authorization: Bearer <token>` | `200` / user info |
| `POST` | `/api/auth/logout` | `Authorization: Bearer <token>` | `200` / logged out |

The server never returns the password hash. Account IDs in JSON are strings
to avoid integer precision loss in JavaScript clients.

## Before external release

This is not yet a publicly deployable auth stack. Required before any
internet exposure:
- TLS for client–server links (even if the server is behind a reverse proxy);
- per-account and per-source login throttling and abuse controls;
- auditing, database backups, monitoring, secrets management, and migration tooling;
- proper concurrency: PBKDF2 verification blocks Qt's event loop at present;
- token handling in the GUI (non-loggable, protected memory, logout everywhere);
- tests using an isolated test PostgreSQL instance, and access control for contacts/chat rooms.
