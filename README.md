# fastapi_jwt_auth

FastAPI authentication service (JWT access/refresh tokens, email verification,
password reset) with SQLAlchemy async and slowapi rate limiting.

## Rate limiting

Rate limits are enforced by slowapi in `app/core/rate_limiter.py`.

- **Storage**: controlled by `RATE_LIMIT_STORAGE_URI`.
  - `memory://` (default) — per-process in-memory storage. Limits are **not**
    shared between processes, so this is only safe with **one worker**.
  - `redis://host:port/db` (or `rediss://...`) — shared storage, required for
    multi-worker deployments (`--workers > 1`, gunicorn, multiple replicas).
    The `redis` package is included in `requirements.txt`.
  - If Redis is configured but unreachable, rate-limited requests fail with 500.
- **Client IP behind a proxy**: `get_remote_address` uses the ASGI `client`
  address, which is rewritten from `X-Forwarded-For` / `X-Forwarded-Proto`
  by `ProxyHeadersMiddleware` in `app/main.py`. Only peers listed in
  `FORWARDED_ALLOW_IPS` (comma-separated IPs, default `127.0.0.1`) are
  trusted to supply those headers; set it to your reverse proxy address(es),
  e.g. `FORWARDED_ALLOW_IPS=127.0.0.1,10.0.0.0/8` or `*` only if the app is
  not directly reachable. The middleware is attached at the app level, so it
  works regardless of how the server is launched (`uvicorn app.main:app`,
  gunicorn, `fastapi run`, or `python -m app.main`).
- When `RATE_LIMIT_STORAGE_URI=memory://` and `WEB_CONCURRENCY > 1`, a warning
  is logged at startup.

## Running

```bash
pip install -r requirements.txt
uvicorn app.main:app --port 8080
```

Multi-worker with shared limits:

```bash
RATE_LIMIT_STORAGE_URI=redis://localhost:6379/0 \
FORWARDED_ALLOW_IPS=127.0.0.1 \
uvicorn app.main:app --port 8080 --workers 4
```
