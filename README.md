# PhishGuard India

PhishGuard India is an authenticated phishing research application. It accepts URLs, SMS text, `.eml` messages, and QR images, returns observable evidence with explicit limitations, and stores analysis records in PostgreSQL.

## Current implementation

- **URL**: syntax, scheme, embedded credentials, IP literals, local destinations, punycode, hostname shape, selected suspicious terms, URL shorteners, and a small configured Indian brand lookalike list. It does not open the URL or check redirects, registration age, live reputation, or page content.
- **SMS**: extracts URLs and observable pressure-language terms, then applies the URL structural checks.
- **Email**: parses `.eml` locally, reads selected headers and text body, extracts URLs, and reports any Authentication-Results values as unverified claims from the uploaded message. Attachments are not opened or executed; remote content is not loaded.
- **QR**: decodes PNG, JPEG, and WebP images. URL payloads use the URL analyzer. Other payloads are shown as unverified and never executed.
- **Results**: rule findings, ML output, and combined verdict are separate fields. No model is bundled, no confidence is fabricated, and unavailable inference is reported explicitly. The current rules emit `Suspicious` or `Cannot Determine`; they do not claim `Phishing` or `Safe`.
- **Campaigns**: submissions with the same exact extracted domain share a persisted campaign. There is no fuzzy matching.
- **Authentication**: Clerk sessions are verified by the API using the configured issuer and JWKS endpoint. User, Analyst, and Admin roles are resolved server-side from `ANALYST_CLERK_USER_IDS` and `ADMIN_CLERK_USER_IDS`; clients cannot grant roles.
- **Storage**: validated email and QR uploads are written to `STORAGE_DIR` under generated names. The database stores upload metadata and a content hash, not file bytes. The filesystem path is never returned to clients.

## Requirements

- Python 3.10 or newer
- Node.js 20.9 or newer and npm
- PostgreSQL
- A Clerk application

## Configuration

Copy `.env.example` to `.env` and set `DATABASE_URL`, `CLERK_ISSUER`, and `CLERK_JWKS_URL`. Add Clerk user IDs to the server-side role lists only when those privileges are intended. Do not put Clerk secrets, PostgreSQL passwords, or private keys in source control.

### Neon PostgreSQL

In the Neon Console, open **Connect**, select the branch, database, and role, then copy the connection string. Use the **pooled** connection string (hostname includes `-pooler`) for `DATABASE_URL` in the running API. Keep `sslmode=require`; SQLAlchemy accepts Neon's standard `postgresql://` URL and selects the installed psycopg 3 driver automatically. For schema migrations, set `MIGRATION_DATABASE_URL` to the **direct** connection string (without `-pooler`) and run `alembic upgrade head`. If `MIGRATION_DATABASE_URL` is unset, Alembic uses `DATABASE_URL`.

Treat both URLs as secrets because they contain database credentials. Store them in the API host's secret manager or local `.env`, never in frontend variables or source control. See Neon's [connection guide](https://neon.tech/docs/get-started/connect-neon) and [pooling guide](https://neon.tech/docs/connect/connection-pooling).

Copy `frontend/.env.example` to `frontend/.env.local` and set `NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY` and `NEXT_PUBLIC_API_BASE_URL`. Configure `CORS_ORIGINS` on the API to the exact frontend origin.

`STORAGE_DIR` must point to a private directory outside `frontend/public`. The default `./var/private-uploads` is ignored by Git. Keep production secrets in the deployment environment, not in either example file.

## Run locally

From the repository root, create a Python environment, install dependencies, and apply migrations:

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
alembic upgrade head
uvicorn backend.main:app --reload --env-file .env
```

In a second terminal:

```powershell
Copy-Item frontend\.env.example frontend\.env.local
Set-Location frontend
npm ci
npm run dev
```

The API is served on `http://localhost:8000`; the frontend is served on `http://localhost:3000`. Sign in with Clerk before submitting analysis. Use the official Clerk dashboard to configure sign-up methods and redirect URLs.

## API

All `/api` endpoints require a Clerk Bearer token except `/api/profile` is also protected. Role restrictions are enforced by the API.

| Method and path | Access | Purpose |
| --- | --- | --- |
| `GET /health` | Public | Database connectivity check |
| `POST /api/analyze/url` | User | JSON `{ "url": "https://…" }` |
| `POST /api/analyze/sms` | User | JSON `{ "text": "…" }` |
| `POST /api/analyze/email` | User | Multipart `.eml` file |
| `POST /api/analyze/qr` | User | Multipart PNG/JPEG/WebP image |
| `GET /api/history` | User | Current user’s recent submissions |
| `POST /api/feedback` | User | Store feedback or a report |
| `GET /api/campaigns` | Analyst/Admin | Exact-domain campaigns with related submission IDs |
| `GET /api/analyst/overview` | Analyst/Admin | Counts calculated from persisted data |
| `GET /api/analyst/feedback` | Analyst/Admin | Submitted feedback and reports |
| `GET /api/admin/overview` | Admin | Persisted user, submission, feedback, and campaign counts; access is audited |
| `GET /api/profile` | User | Clerk user ID and server-resolved role |

Responses separate `rule_based_findings`, `ml_prediction`, and `combined_result`. SMS text and email body text are not retained in analysis records. Extracted URL evidence keeps the scheme and host while redacting path/query values. Original email and QR files remain in the private upload directory for the configured local retention period (currently no automatic expiry is implemented).

## Database

SQLAlchemy models cover users, analysis submissions/results, uploaded-file metadata, feedback/reports, campaigns, and audit events. Alembic owns schema changes. Run `alembic upgrade head` after setting `MIGRATION_DATABASE_URL` (recommended direct Neon URL) or `DATABASE_URL`.

## Tests and checks

```powershell
.venv\Scripts\python.exe -m pytest backend\tests -q
Set-Location frontend
npm run lint
npx tsc --noEmit
npm run build
```

Tests use an isolated SQLite database for API behavior. Production and local application data use PostgreSQL; a PostgreSQL server is required to verify the migration against the target database.

## Security and known limits

- URL submissions are not fetched, which prevents this release from making server-side requests to attacker-controlled URLs. Redirect safety, DNS reputation, and live domain data remain unimplemented and are returned as limitations.
- The rate limiter is process-local. Multi-worker production deployments must also configure a shared edge/API gateway rate limit.
- There is no automatic upload retention job or authenticated file-download endpoint.
- Campaign grouping uses exact domains only; it does not infer relationships from wording, sender patterns, infrastructure, or approximate matches.
- Model loading/inference is an interface only. Set `MODEL_PATH` and `MODEL_VERSION` for tracking; the model adapter remains unavailable until a separately validated inference implementation is supplied.
- No Supabase services or SDKs are used.
