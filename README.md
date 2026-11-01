# Mail Signal

An evidence-based email verification workspace for B2B lead operations. Python 3.12+, FastAPI, SQLite, and a locally served browser interface. Verification logic is independent of the UI.

**An accepted SMTP recipient is not proof of mailbox existence or inbox placement.** The default installation performs syntax and DNS checks only. SMTP probing and actual-email testing require separate, explicit configuration. No real email is sent by the verification pipeline.

## Run Locally

From this directory in PowerShell:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e '.[dev]'
.\.venv\Scripts\python.exe -m uvicorn email_intelligence.api:create_app --factory --host 127.0.0.1 --port 8765 --no-proxy-headers
```

Open http://127.0.0.1:8765. Interactive API documentation is at http://127.0.0.1:8765/docs; the machine-readable contract is at `/openapi.json`. The dashboard uses local assets. Interactive API documentation additionally loads Swagger assets from jsDelivr.

For configuration, duplicate [.env.example](.env.example) as `.env` locally and edit its values. Settings are loaded on startup; restart after changing them. Never commit `.env` or share its secrets. The current workspace already has an installed `.venv`.

## What Is Implemented

- Single-address checks and a dashboard showing independent flags, timestamps, confidence, reasons and raw evidence.
- Bulk lists and UTF-8 CSV uploads with selectable email columns and sample previews, up to 2,000 rows per job by default.
- Complete live job lists in upload order, showing Queued, Checking, Completed or Failed for every row, with clickable result evidence and status filters. Bulk Activity retains job history; there are no percentage-completion bars.
- Persisted jobs, bounded workers, individual row commits, interrupted-job recovery and explicit temporary-failure retries.
- CSV and Excel exports, with spreadsheet formula injection protection. Export filters support status and job ID.
- Configurable provider and role lists, DNS TTL caching, SMTP recipient probes and cached random-recipient comparisons.
- A separate API-only authorized-delivery module, DSN import, and optional read-only IMAP monitoring.

Example CSV:

```csv
email,company
john@your-authorized-company.com,Your Company
sales@your-authorized-company.com,Your Company
```

Choose a CSV, select the email column from its headers, check the sample values, then select Import & verify. Column names need not be `email`; duplicate header names are distinguished by column position. The preview does not start verification. Other CSV columns are ignored. Duplicate rows are retained as separate verification attempts. Malformed email addresses become `INVALID` results; malformed CSV structure is rejected before a job is queued.

The upload opens its entire live row list immediately, including unfinished rows. The list refreshes every two seconds while the page is visible. Click a completed row for its evidence, or an unfinished row to watch its state until its result arrives. Select a status tab to view just that category. Open any previous job from Bulk Activity to view its full list again. A Checking state means the row is being verified; it does not claim that a particular SMTP command has completed.

## Architecture

| Component | Module | Responsibility |
| --- | --- | --- |
| EmailNormalizer / SyntaxValidator | [syntax.py](email_intelligence/syntax.py) | Standards-aware parsing, NFC normalization, ASCII IDN domain conversion |
| DNSValidator / MXResolver | [dns_checks.py](email_intelligence/dns_checks.py) | Domain existence, prioritized MX, null MX, A/AAAA fallback and TTL caching |
| DisposableDomainDetector / FreeEmailDetector / RoleAddressDetector | [detectors.py](email_intelligence/detectors.py) | Independent classifications from editable data |
| SMTPVerifier / CatchAllDetector | [smtp_checks.py](email_intelligence/smtp_checks.py) | Safe SMTP transport and random-recipient comparisons |
| VerificationOrchestrator | [orchestrator.py](email_intelligence/orchestrator.py) | Evidence collection and conservative final classification |
| VerificationResult | [models.py](email_intelligence/models.py) | Typed observations and independent nullable signals |
| VerificationRepository / JobRunner | [repository.py](email_intelligence/repository.py), [jobs.py](email_intelligence/jobs.py) | SQLite WAL persistence, transactional work claiming and recovery |
| DeliveryTestService / BounceProcessor | [delivery.py](email_intelligence/delivery.py) | Authorized sends, idempotency and correlated delivery-status reports |
| BounceMonitor | [monitor.py](email_intelligence/monitor.py) | Optional read-only IMAP polling with persistent UID cursors |
| FastAPI / browser UI | [api.py](email_intelligence/api.py), [static](email_intelligence/static/index.html) | Integration endpoints and a responsive operator workspace |

Libraries: `email-validator` for parsing; `dnspython` for DNS; standard-library `smtplib`, `email`, `imaplib`, `ssl` and `sqlite3` for transport, reports and storage; Pydantic for typed models/settings; `openpyxl` for Excel. The tests use pytest, HTTPX and a local aiosmtpd server. Lucide icons are vendored with their license.

## Classification Contract

| Status | Required evidence |
| --- | --- |
| `INVALID` | Invalid syntax, authoritative NXDOMAIN, null MX/no mail route, or a target RCPT response of 550/551/553 with address-specific enhanced status 5.1.1 or 5.1.3 |
| `DISPOSABLE` | Syntactically usable address on the configured disposable list, unless a permanent domain/mail-route failure takes precedence |
| `CATCH_ALL` | The same MX accepts the target and a highly unlikely random recipient; this means **potentially** catch-all |
| `VALID` | The target is SMTP-accepted while the random recipient is explicitly rejected with an address-specific status; confidence is MEDIUM, not a delivery guarantee |
| `UNKNOWN` | Everything else, including disabled probing, policy refusal, 4xx deferral, connection problems and inconclusive catch-all comparison |

`confidence` describes the evidence supporting the classification, not a delivery probability. `null` signals mean not established or not attempted. Role-based addresses are never invalidated merely for being role-based. The `mx_found` flag refers to explicit MX records; implicit A/AAAA mail routing is separately recorded as `implicit_mx`.

### Stage Limitations

1. **Syntax:** Unicode local parts, quoted local parts and internationalized DNS domains are supported. Local-part case is retained except for standardized case-insensitive role names normalized by the library. Display-name wrappers, comments/obsolete forms and IP-literal domains are outside this Internet business-address tool's supported input profile. Syntax validity does not establish mail routing.
2. **Domain:** DNS queries can fail because of the resolver or network. NXDOMAIN is permanent evidence; timeouts, SERVFAIL and resolver failures remain temporary. NOERROR without an SOA answer can still establish domain existence.
3. **MX:** A lone `0 .` declares no mail service. Missing MX falls back to A/AAAA. Mixed null-MX records are treated as uncertain. DNS routing says nothing about a particular mailbox. dnspython honors DNS TTLs, including negative cache TTLs where authoritative SOA information is supplied.
4. **Provider lists:** The bundled disposable list is deliberately a small starter list, not comprehensive threat intelligence. Update [providers.json](email_intelligence/data/providers.json) or set `EV_PROVIDER_LIST` to a maintained JSON file with `disposable`, `free`, and `roles` arrays. Use lowercase ASCII/punycode domains. Lists are re-read on checks, so updates need no code deployment. A disposable flag is not a mailbox-existence claim.
5. **SMTP:** 250/251 means recipient accepted, not confirmed existence. Generic 550/551/553 responses are recorded as rejection signals but remain UNKNOWN without recipient-specific evidence. Spam-policy failures such as 5.7.1 must not be mistaken for nonexistent recipients. SMTPUTF8 is required for internationalized local parts; otherwise the result stays unknown.
6. **Catch-all:** `random-string@real-domain.com` changes the local part, not the domain. One random recipient is generated per domain/MX cache entry, retained for 15 minutes, including inconclusive outcomes. This cache is process-local and resets on restart. Providers can deliberately accept all recipients, reject probes or change behavior over time. No sequence of random addresses is used to get around restrictions.
7. **Delivery:** Relay acceptance, a delivery-status report, and an observed inbox message are different facts. No bounce never proves delivery; delayed bounces may arrive hours later. Silent discard and spam-folder placement cannot be observed without authorized receiver-side access. Even a reported successful DSN does not establish inbox placement. No status is promoted to VALID based on a send or lack of bounce.

## Enable SMTP Probing

Only enable probing where permitted by your organization and the recipient providers. Configure a real identity you control:

```dotenv
EV_SMTP_ENABLED=true
EV_SMTP_SENDER=checks@your-checker-domain.com
EV_SMTP_EHLO=checker.your-checker-domain.com
```

Use a real sender address and a DNS hostname belonging to a domain you control, not the placeholder values above. For an authorized laptop setup without a suitable hostname, set `EV_SMTP_EHLO=auto` instead. This uses an RFC-style IPv4 or IPv6 address literal derived from the connected SMTP socket. It does not claim that a nonexistent hostname exists, discover a public IP through an external service, or require new DNS records. Behind NAT or a local security proxy the socket address may be private or loopback; receiving servers may reject that identity. Auto mode does not provide a trusted public mail-server identity or guarantee acceptance.

These settings go in your local `.env`; restart the application after changing them. Check `/api/health` for `smtp_enabled: true` and the dashboard's DNS + SMTP mode. Existing results are historical; start a new job to check them with SMTP enabled.

Recipient probing does not log in to Gmail, Outlook or a sending relay, so it needs no SMTP username, app password or API key. It connects directly to the recipient's MX on outbound TCP port 25. Your network or hosting provider must permit that connection. A provider can still refuse probing, in which case UNKNOWN is the correct outcome. The `EV_DELIVERY_*` settings are for separate actual-email delivery tests and are not needed for recipient probing.

The transport connects to port 25, reads the greeting, sends EHLO, negotiates validated STARTTLS if advertised, then sends MAIL FROM and RCPT TO. It sends QUIT and closes the connection without issuing DATA. Authentication is never attempted by the probe.

Default controls: four workers, a three-second interval between probes for the same recipient domain, eight-second socket-operation timeouts and one retry with exponential backoff. Retry count is capped at two; concurrency at sixteen. MX failover considers at most three advertised hosts and only follows temporary connection-stage failures, not recipient/policy refusals. A complete check can take longer than a socket timeout because it contains several commands and may include a catch-all probe.

All SMTP destination addresses must be globally routable. Private, loopback, link-local, multicast, reserved and IPv6 transition addresses are blocked. The socket connects to a checked IP address while preserving the original MX hostname for TLS validation, avoiding a second DNS resolution. Internal-only mail servers are intentionally unsupported.

Some networks block outbound port 25; some providers intentionally block recipient enumeration. Fix legitimate network prerequisites through your administrator or accept UNKNOWN. Do not bypass provider controls, rotate identities to evade restrictions, or turn on debug logging that could expose credentials.

DNS queries retry once over TCP after a UDP timeout, using the same configured resolver and the same per-query timeout. NXDOMAIN and other DNS responses are not retried this way. Observations include `transport` and, when applicable, `udp_error`. This is a bounded transport fallback, not a change of DNS provider or a circumvention of filtering.

On a company-managed laptop or network (including Zscaler), obtain IT approval before direct recipient probing. A successful SMTP greeting does not establish that STARTTLS or recipient checks are permitted. If TLS times out or is reset, retain UNKNOWN and pause probing; do not disable certificate validation, downgrade TLS, disable security software, change VPN/proxy routing, or use another network to evade policy. Ask IT whether direct outbound SMTP with STARTTLS is permitted for this business purpose and whether an approved verification service should be used instead. No Google Workspace password or Hostinger DNS change fixes a managed-network TLS restriction.

## Authorized Delivery Tests

This optional feature is accessed through the API, not the ordinary Verify button. It is disabled by default and never runs automatically as part of verification.

Before enabling it:

1. Use your own clearly identified checker domain and a real, monitored sender mailbox.
2. Configure SPF authorizing the relay, enable relay-side DKIM signing, and configure aligned DMARC. Verify the actual Authentication-Results in a controlled received test. The app checks for relevant DNS records but cannot independently prove your relay signs or aligns correctly.
3. Set `EV_DELIVERY_AUTH_CONFIRMED=true` only after that validation, set the relay host/port and credentials, sender, checker domain and DKIM selector, and enable `EV_DELIVERY_ENABLED`.
4. Set `EV_AUTHORIZED_RECIPIENTS` to a JSON list of controlled inboxes or recipients who explicitly authorized testing. Withdrawn authorization must be removed from this list. Restart after configuration changes.
5. Monitor the sending mailbox either through the optional IMAP configuration or an existing authorized mailbox workflow that uploads DSN messages to this API.

The relay connection requires STARTTLS with certificate validation. Use a STARTTLS submission port, normally 587; implicit-TLS port 465 is not supported. The message identifies the checker, explains the authorized test, and contains plain text only, without tracking. At most one delivery-test submission is permitted per minute in the application process.

`POST /api/delivery` accepts:

```json
{
  "result_id": "existing-verification-result-id",
  "request_id": "0d301eb6-cf37-4078-92d9-1c2fe77a6b72",
  "authorized": true
}
```

Use a newly generated UUID for a newly authorized test, and reuse that UUID when retrying the API request. The test record is persisted **before** network submission. Repeated request IDs return the existing record, even after a crash or timeout. No automatic resend occurs when the outcome is uncertain.

`delivery_accepted` records **relay submission acceptance**, not recipient-server or inbox delivery. Test states include `relay_accepted`, `submission_rejected`, `reported_bounce`, `reported_delivery`, and `unresolved`. A relay-accepted record without a DSN is still unresolved as to final delivery. There is no timer that turns lack of bounce into success.

Upload a raw `.eml` to `POST /api/delivery/{test_id}/dsn` using multipart field `file`. The parser requires a standards-based delivery-status part, matching ENVID or returned original Message-ID, and matching recipient. Failed reports require a 5.x status; delayed reports require 4.x. Repeated identical reports are deduplicated. Unstructured bounce prose and internationalized `message/global-delivery-status` reports are not interpreted as evidence. DSNs are *reported* outcomes, not cryptographic proof.

For automatic monitoring, configure `EV_IMAP_HOST`, `EV_IMAP_USERNAME`, `EV_IMAP_PASSWORD` and, optionally, mailbox/port/poll interval. IMAP uses certificate-validated TLS and readonly selection with BODY.PEEK. It reads at most 25 messages per poll, skips messages larger than 1 MB, and persists cursors scoped to account, mailbox and UIDVALIDITY. No message is deleted or marked read. Only reports correlated to this application's persisted test records affect results. This is a single monitored account, not a general mail gateway.

## API Integration

| Method | Route | Purpose |
| --- | --- | --- |
| GET | `/api/health` | Current operating mode and limits |
| POST | `/api/verify` | Single check: `{"email":"name@company.com"}` |
| GET | `/api/results` | Paginated results; `limit`, `offset`, `status`, `job_id` |
| GET | `/api/results/{id}` | Full evidence record |
| GET | `/api/summary` | All-time status counts |
| POST | `/api/jobs` | Bulk JSON: `{"emails":[...],"name":"..."}` |
| POST | `/api/jobs/csv` | Multipart CSV field `file` |
| POST | `/api/csv/preview` | Multipart CSV field `file`; returns column positions, names, samples and row count without creating a job |
| GET | `/api/jobs/{id}/items` | All uploaded rows in original order with processing state, attempts, error and result summary |
| GET | `/api/jobs` | Recent job progress |
| GET | `/api/jobs/{id}` | Progress and worker errors |
| POST | `/api/jobs/{id}/retry` | New job containing temporary-error and failed rows |
| POST | `/api/results/{id}/retry` | Retry a temporary-error result, preserving history |
| GET | `/api/export/csv` or `/api/export/xlsx` | Filtered exports; maximum 10,000 results per request, with offset pagination |
| GET | `/api/delivery/readiness` | Authorized-delivery configuration/DNS preflight |
| POST | `/api/delivery` | Explicit authorized submission |
| GET | `/api/delivery/{id}` | Submission and reported delivery events |
| GET | `/api/results/{id}/delivery` | Delivery tests for a result |
| POST | `/api/delivery/{id}/dsn` | Correlate a raw delivery-status notification |

Remote API access requires `EV_API_KEY`. Send it in `X-API-Key`, not in query strings. The dashboard connection dialog holds the key only in page memory. Swagger's Authorize control supports the same header.

CSV import accepts an optional multipart `column_index` field (zero-based). Without it, the API preserves the original convention of requiring exactly one header named `email`. The browser always sends the selected column index. Preview and import apply the same CSV structure, row-count and upload-size limits.

```powershell
$body = @{ email = 'john@your-authorized-company.com' } | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8765/api/verify -ContentType application/json -Body $body
```

The default local-only mode validates loopback client addresses and Host headers. Cross-origin browser access is denied. Keep `--no-proxy-headers` for local use. Behind a reverse proxy, configure TLS, trusted forwarding, authentication, body limits and ingress rate limiting deliberately; do not expose an unauthenticated proxy that makes remote clients appear local.

## Persistence And Operational Boundaries

- Run **one application process** per database, with the configured internal worker pool. Multiple Uvicorn workers/replicas sharing this database are not supported: SMTP rate limits, delivery locks and startup recovery are process-scoped. Horizontal scaling requires a shared queue, leases and distributed rate limits.
- SQLite lives under `storage/`. Queued work survives restarts. In-progress rows are requeued on startup up to three claims, then retained as failed. Completed rows are not rerun. Application exceptions are stored as worker failures, never fabricated verification results.
- SMTP retries are bounded and automatic; bulk retries after a final temporary result are explicit. The queue admits at most 10,000 pending rows. Single-request admission is also bounded.
- The DNS cache follows DNS TTLs; catch-all cache entries live for 15 minutes. Verification results are historical evidence, not indefinitely current truth.
- Export pagination defaults to the most recent 10,000 matching records. Use `offset` for more; Excel cells have a 32,767-character limit, so use CSV or the JSON API when you need unusually large complete evidence payloads.
- Emails and observations are personal/business data. SQLite is not encrypted by this application. Apply disk encryption, restricted filesystem permissions, retention rules and authorized backups. No automatic deletion policy is imposed.
- Verification logs contain JSON completion events keyed by result ID, rather than full address lists. Transport observations are retained in the database. Uvicorn access logs and unexpected exception traces are separate runtime logs.
- The bundled domain lists are not automatically refreshed from third parties. Supply and maintain your own vetted dataset for production use.

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m ruff check email_intelligence tests
node --check email_intelligence/static/app.js
```

Tests cover syntax/IDN normalization, quoted and Unicode local parts, DNS null MX/fallback/timeouts, SMTP acceptance/rejection/policy refusal, cleanup, retry bounds, private-network protection, catch-all comparison, persistence, crash recovery, CSV/Excel, API authentication, chunked upload limits, authorized delivery and DSN correlation. Local UDP DNS and aiosmtpd SMTP fixtures verify actual protocol handling without contacting recipient infrastructure or sending external mail.

Real outbound SMTP policy, relay credentials, SPF/DKIM alignment and real IMAP credentials must be validated in your authorized environment. These are not established by mock tests.