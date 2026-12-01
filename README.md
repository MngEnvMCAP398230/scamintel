# ScamIntel

ScamIntel is a proof-of-concept agentic application on Azure Container Apps for a simulated use case of collecting and investigating citizen-submitted suspected scam reports across **Web**, **Email (Agent 365)**, and **Telegram** channels.

## 1. Architecture

### 1.1. High level components

```mermaid
flowchart TD
    subgraph ACA[Azure Container Apps]
        subgraph ingress
            EasyAuth[Easy Auth]
            Notifications[A365 notifications SDK]
        end
        TelegramBot[Telegram Bot] --> Agent[Langchain agent]
        EasyAuth --> Agent
        Notifications --> Agent
        Agent --> AgentTools[Langchain tools]
        Agent --> Otel[Microsoft OpenTelemetry SDK]
    end
    Telegram --> TelegramBot
    Email --> Notifications
    Browser --> EasyAuth
    ACA -.- ACR[Azure Container Registry]
    ACA -.- Files@{ shape: docs, label: "Azure Files NFS share" }
    Agent -.-Foundry
    Otel --> Observability[A365 observability service]
    AgentTools --> Postgres[(Azure PostgreSQL)]
    AgentTools --> Sentinel[(Sentinel/Log Analytics)]
    AgentTools --> Search[Search: Keenable + Tavily]
```

### 1.2. Virtual network components

```mermaid
flowchart TD
    subgraph VNet[Virtual network]
        subgraph CAE[Azure Container Apps Environment]
            ACA[Azure Container Apps]
        end
        Postgres[(Azure PostgreSQL)]
        subgraph DNS[Private DNS Zones]
            DNS_PE[Storage endpoint zone]
            DNS_PG[Database zone]
        end

        PE[/Azure Storage private endpoint/]
        CAE -->|volume mount| PE
        ACA -.->|resolve storage endpoint| DNS_PE
        ACA -.->|resolve database| DNS_PG
        DNS_PE -.-> PE
        DNS_PG -.-> Postgres
    end
    subgraph Public
        ACA --> Foundry
        ACA --> Sentinel
        PE --> Files@{ shape: docs, label: Azure Files NFS share }
        ACR[Azure Container Registry] -->|container image| ACA
    end
```

### 1.3. Identity and access management

```mermaid
flowchart TD
    UAMI[User-assigned managed identity]
    UAMI -.->|federated identity credential| AgentUser[Agent user]
    UAMI -.->|federated identity credential| EasyAuth[Easy auth app registration]
    UAMI -->|Cognitive Services User| Foundry
    UAMI -->|AcrPull| ACR[Azure Container Registry]
    AgentUser -->|database role and grant| Postgres[Azure PostgreSQL]
    AgentUser -->|Log Analytics Data Reader| Sentinel[Sentinel/Log Analytics]
    AgentUser -->|Monitoring Metrics Publisher| Sentinel
```

## 2. Investigation Flow

1. **Intake:** The app stores the report as `pending`. Web and Telegram requests schedule triage in the app process; email handlers await triage before replying. Background work is not backed by a durable queue.
2. **Triage:** The app extracts URLs, domains, email addresses, IPv4 addresses, and phone numbers. It resolves domains and checks observables against `ThreatIntelIndicators` and `ScamIntel_CL`. If a Foundry model is configured, a LangChain agent can enrich unmatched entities with DNS, DNS blocklist, and configured Keenable or Tavily search tools. The app saves a versioned assessment and sets the report to `triaged`.
3. **Review and publication:** Staff can update entity findings and commit a verdict: `suspected_scam`, `likely_benign`, or `inconclusive`. The commit stores a new assessment and sets the report to `committed`. For `suspected_scam`, the app attempts to publish flagged entities and entities matched to `public_web` or `scamintel` to `ScamIntel_CL`. Publication happens after the database commit; a failed upload is reported separately and does not roll back the review.

```mermaid
flowchart TD
    Agent[Langchain agent]
    Telegram -->|via bot| Agent
    Email -->|via A365 notifications| Agent
    Browser -->|web submission| Agent
    Agent --> Extraction
    Search[Search: Keenable + Tavily]
    subgraph Azure PostgreSQL
        Reports[(Reports)]
        Entities[(Entities)]
    end
    Extraction -->|new report| Reports
    Extraction -->|new entities| Entities
    subgraph Sentinel
        scamintel[(ScamIntel_CL)]
        mdti[(ThreatIntelIndicators)]
    end
    subgraph Triage
        SearchTI{match threat intelligence}
        SearchTI -.->|search| mdti
        SearchTI -->|yes| UpdateEntity[Update entity record with findings]
        SearchTI -->|no| SearchScamIntel{match scam intel base}
        SearchScamIntel -.->|search| scamintel
        SearchScamIntel -->|yes| UpdateEntity
        SearchScamIntel -->|no| SearchWeb{search web information}
        SearchWeb -->|signs of malice| UpdateEntity
        SearchWeb -->|nothing found| TriageComplete[Update report with triage assessment]
        UpdateEntity --> TriageComplete
    end
    SearchWeb -.->|search| Search
    Extraction --> SearchTI
    UpdateEntity -->|update| Entities
    TriageComplete -->|update| Reports
    subgraph Human review
        TriageComplete --> Review{Approve ?}
        Review -->|yes| HumanComplete[Report completed]
        Review --> |no| HumanInvestigate[Human manual investigation]
        HumanInvestigate --> HumanUpdate[/Edit record with human findings/]
        HumanUpdate --> HumanComplete
        HumanUpdate -->|update| Reports
        HumanUpdate -->|update| Entities
        HumanComplete -->|insert new or repeated entities | scamintel
    end
```

## 3. Project components

### 3.1. Data model

| Table | Contents |
| --- | --- |
| `users` | Browser identities keyed by Entra tenant and object ID. |
| `reports` | Channel, source message ID, subject, body, processing status, and latest verdict. Email and Telegram reports have no linked browser user. |
| `entities` | Extracted indicators with match source, evidence, confidence, and publication flag. |
| `assessments` | Versioned automated and staff verdicts and rationales, with the reviewer ID where applicable. |

### 3.2. HTTP routes

Browser API calls use the identity supplied by Easy Auth. Mutating browser API requests require either `X-Requested-With` or `X-CSRF-Token`; if an `Origin` header is sent, its host must match the request host. `{id}` denotes a report UUID.

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/` | Single-page web UI (overview `#/`, citizen portal `#/citizen`, and staff console `#/staff`). |
| `GET` | `/health`, `/api/health` | HTTP liveness; returns `ok` without checking dependencies. |
| `GET` | `/api/me` | Return the signed-in user's profile. |
| `GET` | `/api/reports` | List the signed-in user's reports. |
| `POST` | `/api/reports` | Submit JSON with required `body_text` and optional `subject`; returns `201` with the new report. |
| `GET` | `/api/reports/{id}`, `/api/staff/reports/{id}` | Return the report, entities, and assessment history. |
| `GET` | `/api/staff/reports` | List reports across channels; accepts an optional `status` query parameter. |
| `POST` | `/api/staff/reports/{id}/commit` | Save a review with `verdict`, `rationale`, and optional `entities` updates; returns `detail` and `publication`. |
| `POST` | `/api/telegram/webhook` | Receive Telegram text or captions. Checks the Telegram secret header when configured. |
| `GET`, `POST` | `/api/messages` | GET is a no-op check; POST receives Microsoft 365 agent activities through the SDK adapter. |

> **Access control:** The current app authenticates browser API callers but does not enforce staff roles on staff APIs or report ownership on either report-detail route. Enforce those checks before allowing citizen and staff access to the same deployment. Keep the backend behind trusted authentication ingress that supplies the identity headers; do not accept caller-supplied identity headers from untrusted clients.

### 3.3. Configuration

| Area | Environment variables |
| --- | --- |
| HTTP | `HOST` (default `0.0.0.0`), `PORT` (`8080`), `LOG_LEVEL` (`INFO`). `ALLOW_DEV_AUTH` is for local testing only. |
| PostgreSQL | `PGHOST`, `PGUSER`, `PGDATABASE` (`scamintel`), `PGPORT` (`5432`), `PGSSLMODE` (`require`). With `PGPASSWORD` unset, the app requests an Entra Agent User token. |
| Azure AI Foundry | `FOUNDRY_PROJECT_ENDPOINT` and `FOUNDRY_MODEL` enable model-assisted triage; `UAMI_CLIENT_ID` selects the user-assigned managed identity. |
| Microsoft 365 Agents | `AGENTIC_INSTANCE_ID`, `AGENTIC_USER_ID`, and the five service-connection settings below. `TENANT_ID` is an app fallback and a deployment template input. |
| Azure Monitor | `WORKSPACE_ID` is the workspace ID used for queries. For ingestion, set `DCE_ENDPOINT` to the logs ingestion URL and `DCR_IMMUTABLE_ID` to the rule's immutable ID. `DCR_STREAM_NAME` defaults to `Custom-ScamIntel_CL`. |
| Public web search | `KEENABLE_API_KEY` and `TAVILY_API_KEY` enable their respective MCP search integrations. |
| Telegram | `TELEGRAM_BOT_TOKEN` is used for acknowledgement messages. Set `TELEGRAM_WEBHOOK_SECRET` to the same secret used when registering the webhook. |

For the federated Microsoft 365 Agents service connection shown in the deployment template, set:

| Variable | Value |
| --- | --- |
| `CONNECTIONS__SERVICE_CONNECTION__SETTINGS__AUTHORITY` | `https://login.microsoftonline.com/<tenant-id>` |
| `CONNECTIONS__SERVICE_CONNECTION__SETTINGS__AUTHTYPE` | `FederatedCredentials` |
| `CONNECTIONS__SERVICE_CONNECTION__SETTINGS__CLIENTID` | Agent blueprint client ID |
| `CONNECTIONS__SERVICE_CONNECTION__SETTINGS__FEDERATEDCLIENTID` | User-assigned managed identity client ID |
| `CONNECTIONS__SERVICE_CONNECTION__SETTINGS__TENANTID` | Entra tenant ID |

### 3.4. Repository layout

| File | Purpose |
| --- | --- |
| [`app.py`](app.py) | aiohttp application, intake handlers, PostgreSQL access, triage, and publishing. |
| [`index.html`](index.html) | Zero-build vanilla JS single-page app (overview, citizen portal, and staff console). |
| [`pyproject.toml`](pyproject.toml) | Python version and dependencies. |
| [`pg-tables.sql`](pg-tables.sql) | PostgreSQL schema and entity lookup index. |
| [`scamintel-dcr.json`](scamintel-dcr.json) | ARM template for the data collection rule and `Custom-ScamIntel_CL` stream. |
| [`Dockerfile`](Dockerfile), [`containerapp.yaml`](containerapp.yaml) | Dependency image and Azure Container Apps deployment template. |

## 4. PostgreSQL Integration

In [`app.py`](app.py), PostgreSQL access uses async **`psycopg` v3** with parameterized SQL queries and dictionary rows (`row_factory=dict_row`), operating against the four tables defined in [`pg-tables.sql`](pg-tables.sql): **`users`**, **`reports`**, **`entities`**, and **`assessments`**.

### 4.1. Connection and authentication

* **`get_db_conn()`** — Opens an async `psycopg.AsyncConnection` configured with `dict_row` so queries return `dict[str, Any]`. Reads `PGHOST`, `PGDATABASE` (default `scamintel`), `PGUSER`, `PGPORT` (`5432`), and `PGSSLMODE` (`require`) from environment variables. When `PGPASSWORD` is unset, it acquires an Entra Agent User token scoped to `https://ossrdbms-aad.database.windows.net/.default` via `get_agent_user_token()`. Each `db_*` helper opens a scoped connection (`async with await get_db_conn() as conn:`) and explicitly commits writes.

### 4.2. Identity, intake, and triage write functions

* **`db_upsert_user(tenant_id_val, object_id_val, display_name, email)`** — Called by `resolve_current_user()` on every authenticated `/api/*` request. Executes `INSERT INTO users ... ON CONFLICT (tenant_id, object_id) DO UPDATE`, preserving existing `display_name`/`email` via `COALESCE` when incoming claims are null, updating `last_login_at = now()`, and returning the user row (`RETURNING *`).
* **`db_create_report(reporter_user_id, channel, channel_message_id, subject, body_text)`** — Called by `handle_submit_report()` (`web`), `handle_telegram_webhook()` (`telegram`), and M365 `on_message()` / `on_notification()` (`email`). Inserts a new row into `reports` with `processing_status = 'investigating'` (`reporter_user_id` is populated for web submissions and `NULL` for Telegram/email intakes) and returns the created row (`RETURNING *`).
* **`db_insert_entities(report_id, entities)`** — Called by `investigate_report()` immediately after regex extraction (`url`, `domain`, `email`, `ip`, `phone`). Inserts all extracted observables into `entities` in a single transaction with defaults (`matches = 'none'`, `confidence = 'medium'`, `flag_for_scamintel = FALSE`), returning the inserted rows (`RETURNING *`).
* **`db_update_entity_match(entity_id, matches, evidence_ref, confidence, flag_for_scamintel)`** — Called by `investigate_report()` to update `entities` (`matches`, `evidence_ref`, `confidence`, `flag_for_scamintel`) for a single entity `id`—first when deterministic Sentinel `ThreatIntelIndicators` (`microsoft_ti`) or `ScamIntel_CL` (`scamintel`) hits match, and later when the LangChain agent identifies `public_web` evidence without overwriting existing TI/ScamIntel matches.
* **`db_add_assessment(report_id, verdict, rationale, actor_type, actor_user_id)`** — Called by `investigate_report()` on normal completion and fallback error handling (`actor_type = 'agent'`). Reads `SELECT COALESCE(MAX(version), 0) + 1` from `assessments` for `report_id`, then inserts and returns the next versioned assessment row (`RETURNING *`).
* **`db_update_report_status(report_id, processing_status, assessment)`** — Called by `investigate_report()` to update `reports.processing_status` (to `'triaged'`), `assessment` (`COALESCE(%s, assessment)`), and `updated_at = now()`.

### 4.3. Read functions

* **`db_list_reports(reporter_user_id, status, limit=100)`** — Called by `handle_list_my_reports()` (scoped to `reporter_user_id`) and `handle_staff_list_reports()` (unscoped, optional `status` filter). Selects from `reports r`, `LEFT JOIN users u` for reporter display name and email, and includes a correlated subquery `(SELECT COUNT(*) FROM entities e WHERE e.report_id = r.id) AS entity_count`, ordered by `r.received_at DESC`.
* **`db_get_report_detail(report_id)`** — Called by `handle_report_detail()`, `handle_staff_commit()` (post-commit refresh), and M365 `on_message()` / `on_notification()`. Executes three `SELECT` queries on the same connection:
  1. `reports r LEFT JOIN users u` for the report and reporter identity (returns `None` if missing).
  2. `entities` for `report_id` ordered by `created_at ASC`.
  3. `assessments a LEFT JOIN users u` for versioned assessment history and reviewer identity ordered by `version DESC`.

### 4.4. Transactional staff review commit

* **`db_commit_staff_review(report_id, staff_user_id, verdict, rationale, entity_updates)`** — Called by `handle_staff_commit()` (`POST /api/staff/reports/{id}/commit`). Runs the full staff review atomically in a single transaction:
  1. **Read `reports`**: `SELECT received_at FROM reports WHERE id = %s` (raises `LookupError` if missing).
  2. **Write `entities`**: Applies per-entity overrides (`matches`, `evidence_ref`, `confidence`, `flag_for_scamintel`) via `COALESCE` scoped to `WHERE id = %s AND report_id = %s`.
  3. **Read `assessments`**: Queries `COALESCE(MAX(version), 0) + 1` for `report_id`.
  4. **Write `assessments`**: Inserts a new assessment row with `actor_type = 'staff'` and `actor_user_id = staff_user_id`.
  5. **Write `reports`**: Updates `processing_status = 'committed'`, `assessment = verdict`, and `updated_at = now()`.
  6. **Conditional Read (`entities` + `reports`)**: When `verdict == "suspected_scam"`, selects entities on the report where `flag_for_scamintel = TRUE` or `matches IN ('public_web', 'scamintel')`, then joins `entities e JOIN reports r` across all reports matching `(e.type, e.value)` to compute `MIN(r.received_at)` and `MAX(r.received_at)` for Sentinel `ScamIntel_CL` ingestion payloads.

### 4.5. Table read and write summary

| Function | `users` | `reports` | `entities` | `assessments` |
| --- | --- | --- | --- | --- |
| `db_upsert_user` | **Write + Read** (`UPSERT RETURNING`) | — | — | — |
| `db_create_report` | — | **Write + Read** (`INSERT RETURNING`) | — | — |
| `db_insert_entities` | — | — | **Write + Read** (`INSERT RETURNING`) | — |
| `db_update_entity_match` | — | — | **Write** (`UPDATE`) | — |
| `db_add_assessment` | — | — | — | **Read** (`MAX`) + **Write** (`INSERT RETURNING`) |
| `db_update_report_status` | — | **Write** (`UPDATE`) | — | — |
| `db_list_reports` | **Read** (`LEFT JOIN`) | **Read** (`SELECT`) | **Read** (`COUNT` subquery) | — |
| `db_get_report_detail` | **Read** (`LEFT JOIN` x2) | **Read** (`SELECT`) | **Read** (`SELECT`) | **Read** (`SELECT`) |
| `db_commit_staff_review` | — | **Read** (`SELECT`, `MIN/MAX`) + **Write** (`UPDATE`) | **Write** (`UPDATE`) + **Read** (`SELECT`, `JOIN`) | **Read** (`MAX`) + **Write** (`INSERT`) |

### 4.6. Read and write flowchart

Solid arrows (`-->`) trace **WRITE** operations (`INSERT` / `UPDATE` / `UPSERT`) and dashed arrows (`-.->`) trace **READ** operations (`SELECT`).

```mermaid
flowchart LR
    %% Entry / Orchestrator Callers
    subgraph Callers["Application Workflows & HTTP Handlers"]
        AUTH["resolve_current_user()<br/>(/api/me, /api/reports*, /api/staff/*)"]
        INTAKE["Report Intake<br/>(Web POST, Telegram Webhook, M365 Email)"]
        TRIAGE["investigate_report()<br/>(Async Triage Pipeline)"]
        LIST_API["handle_list_my_reports() /<br/>handle_staff_list_reports()"]
        DETAIL_API["handle_report_detail() /<br/>handle_staff_commit() / Email Reply"]
        COMMIT_API["handle_staff_commit()<br/>(POST /api/staff/reports/{id}/commit)"]
    end

    %% DB Access Functions
    subgraph DBFunctions["PostgreSQL Functions in app.py (via get_db_conn)"]
        FN_USER["db_upsert_user()"]
        FN_CREATE["db_create_report()"]
        FN_INS_ENT["db_insert_entities()"]
        FN_UPD_ENT["db_update_entity_match()"]
        FN_ADD_ASSESS["db_add_assessment()"]
        FN_UPD_STATUS["db_update_report_status()"]
        FN_LIST["db_list_reports()"]
        FN_DETAIL["db_get_report_detail()"]
        FN_COMMIT["db_commit_staff_review()"]
    end

    %% Postgres Tables
    subgraph Postgres["PostgreSQL Tables (pg-tables.sql)"]
        T_USERS[("users")]
        T_REPORTS[("reports")]
        T_ENTITIES[("entities")]
        T_ASSESSMENTS[("assessments")]
    end

    %% Caller -> DB Function triggers
    AUTH --> FN_USER
    INTAKE --> FN_CREATE
    TRIAGE --> FN_INS_ENT
    TRIAGE --> FN_UPD_ENT
    TRIAGE --> FN_ADD_ASSESS
    TRIAGE --> FN_UPD_STATUS
    LIST_API --> FN_LIST
    DETAIL_API --> FN_DETAIL
    COMMIT_API --> FN_COMMIT

    %% DB Function -> Table Reads & Writes
    FN_USER -->|"WRITE: INSERT ... ON CONFLICT DO UPDATE<br/>RETURNING *"| T_USERS
    FN_CREATE -->|"WRITE: INSERT (status='investigating')<br/>RETURNING *"| T_REPORTS
    FN_INS_ENT -->|"WRITE: INSERT (matches='none')<br/>RETURNING *"| T_ENTITIES
    FN_UPD_ENT -->|"WRITE: UPDATE matches, evidence_ref,<br/>confidence, flag_for_scamintel"| T_ENTITIES

    FN_ADD_ASSESS -.->|"READ: SELECT MAX(version) + 1"| T_ASSESSMENTS
    FN_ADD_ASSESS -->|"WRITE: INSERT versioned row<br/>RETURNING *"| T_ASSESSMENTS

    FN_UPD_STATUS -->|"WRITE: UPDATE processing_status,<br/>assessment, updated_at"| T_REPORTS

    FN_LIST -.->|"READ: SELECT r.*"| T_REPORTS
    FN_LIST -.->|"READ: LEFT JOIN reporter info"| T_USERS
    FN_LIST -.->|"READ: SELECT COUNT(*) subquery"| T_ENTITIES

    FN_DETAIL -.->|"READ: SELECT report by id"| T_REPORTS
    FN_DETAIL -.->|"READ: LEFT JOIN reporter & actor info"| T_USERS
    FN_DETAIL -.->|"READ: SELECT entities by report_id"| T_ENTITIES
    FN_DETAIL -.->|"READ: SELECT assessments by report_id"| T_ASSESSMENTS

    FN_COMMIT -.->|"1. READ: SELECT received_at<br/>6b. READ: MIN/MAX(received_at)"| T_REPORTS
    FN_COMMIT -->|"2. WRITE: UPDATE entity overrides"| T_ENTITIES
    FN_COMMIT -.->|"3. READ: SELECT MAX(version) + 1"| T_ASSESSMENTS
    FN_COMMIT -->|"4. WRITE: INSERT staff assessment"| T_ASSESSMENTS
    FN_COMMIT -->|"5. WRITE: UPDATE status='committed'"| T_REPORTS
    FN_COMMIT -.->|"6a. READ: SELECT flagged entities &<br/>6b. JOIN historical matches"| T_ENTITIES
```

## 5. Sentinel Integration

In [`app.py`](app.py), Microsoft Sentinel interactions are split into **Read (KQL queries via Log Analytics)** during automated report triage and **Write (DCR log ingestion)** when a staff reviewer commits a `suspected_scam` verdict.

### 5.1. Authentication helpers

* **`get_agent_user_token(scopes)`** — Acquires an Entra Agent User bearer token via the M365 Agents SDK (`token_provider.get_agentic_user_token`). Uses scope `https://api.loganalytics.io/.default` for Sentinel queries and `https://monitor.azure.com/.default` for DCR ingestion.
* **`AzureAccessTokenProvider`** — Wraps the acquired bearer string as a synchronous `TokenCredential` (`AccessToken`) so Azure's synchronous SDK clients (`LogsQueryClient`, `LogsIngestionClient`) can authenticate inside worker threads.

### 5.2. Read functions (`ThreatIntelIndicators` & `ScamIntel_CL`)

* **`_kql_string_list(values)`** — Deduplicates, trims, and JSON-escapes observable values for safe interpolation into KQL `in~ (...)` filters.
* **`query_log_analytics(kql, timespan_days=30)`** — Core query runner. Reads `WORKSPACE_ID`, fetches a Log Analytics token, and runs `LogsQueryClient.query_workspace()` in `asyncio.to_thread()`. Handles `SUCCESS` and `PARTIAL` results and maps table rows into `list[dict[str, Any]]`.
* **`search_microsoft_ti(indicators)`** — Queries Sentinel's **`ThreatIntelIndicators`** table over **30 days** (`ObservableValue in~ (...)`), deduplicating with `arg_max(TimeGenerated, *) by ObservableValue`, and returns a lowercase observable-keyed dict.
* **`search_scamintel(indicators)`** — Queries Sentinel's custom **`ScamIntel_CL`** table over **90 days** (`EntityValue in~ (...)`), deduplicating with `arg_max(TimeGenerated, *) by EntityValue`, and returns a lowercase entity-keyed dict.
* **`search_scamintel_tool` & `search_microsoft_ti_tool`** — LangChain `@tool` wrappers around `search_scamintel` and `search_microsoft_ti` exposed to the Foundry LLM agent during open-ended investigation, returning JSON strings (or `{"error": ...}` on failure).
* **`investigate_report(report_id, subject, body_text)`** — Triage orchestrator (triggered by Web `POST /api/reports`, Telegram `POST /api/telegram/webhook`, or Email/M365 `POST /api/messages`):
  1. **Deterministic step**: Extracts entities, resolves domain `A`/`AAAA` IPs, and queries both `search_microsoft_ti()` and `search_scamintel()`, persisting hits to PostgreSQL (`microsoft_ti` takes precedence over `scamintel`).
  2. **Agentic step**: Runs a LangChain agent equipped with `search_scamintel_tool` and `search_microsoft_ti_tool` (alongside DNS, DNSBL, and MCP web search tools) for follow-up lookups.

### 5.3. Write functions (`ScamIntel_CL`)

* **`db_commit_staff_review(...)`** — Commits staff edits and verdict to PostgreSQL. When `verdict == "suspected_scam"`, selects report entities where `flag_for_scamintel = TRUE` or `matches IN ('public_web', 'scamintel')`, computes cross-report `FirstObservedAt`/`LastObservedAt`, and builds `ScamIntel_CL` payload dicts.
* **`ingest_scamintel_records(records)`** — Low-level writer. Reads `DCE_ENDPOINT`, `DCR_IMMUTABLE_ID`, and `DCR_STREAM_NAME` (default `Custom-ScamIntel_CL`), acquires an Azure Monitor token, and uploads the batch via `LogsIngestionClient.upload()` inside `asyncio.to_thread()`.
* **`publish_scamintel_records(records)`** — Resilient wrapper around `ingest_scamintel_records()`. Skips empty batches and catches/logs ingestion exceptions (with serialized records) so a Sentinel outage does not fail the HTTP commit after PostgreSQL has committed.
* **`handle_staff_commit(request)`** — Route handler for `POST /api/staff/reports/{id}/commit` that invokes `db_commit_staff_review()` followed by `publish_scamintel_records()`.

### 5.4. Read and write flowchart

```mermaid
flowchart TD
    %% Entry Points
    subgraph Intake["Report Intake (Triggers READ)"]
        WebIn["POST /api/reports<br/>handle_submit_report()"]
        TgIn["POST /api/telegram/webhook<br/>handle_telegram_webhook()"]
        EmailIn["POST /api/messages<br/>on_message() / on_notification()"]
    end

    subgraph StaffCommit["Staff Review (Triggers WRITE)"]
        CommitAPI["POST /api/staff/reports/{id}/commit<br/>handle_staff_commit()"]
    end

    %% Orchestration - Read
    WebIn & TgIn --> Sched["schedule_investigation()"] --> Inv["investigate_report()"]
    EmailIn --> Inv

    Inv -->|"1. Deterministic lookups<br/>(extracted entities + resolved A/AAAA IPs)"| SearchTI["search_microsoft_ti(indicators)<br/>30d lookback"]
    Inv -->|"1. Deterministic lookups"| SearchSI["search_scamintel(indicators)<br/>90d lookback"]

    Inv -->|"2. Open-ended triage"| Agent["LangChain Triage Agent<br/>agent.ainvoke()"]
    Agent -.->|"Optional tool call"| ToolTI["search_microsoft_ti_tool()"] --> SearchTI
    Agent -.->|"Optional tool call"| ToolSI["search_scamintel_tool()"] --> SearchSI

    %% Query Execution Layer
    SearchTI & SearchSI --> KQLList["_kql_string_list()"]
    SearchTI -->|"KQL: ThreatIntelIndicators"| QueryLA["query_log_analytics()<br/>LogsQueryClient.query_workspace()"]
    SearchSI -->|"KQL: ScamIntel_CL"| QueryLA

    %% Auth Layer
    AuthToken["get_agent_user_token()<br/>+ AzureAccessTokenProvider"]
    AuthToken -.->|"api.loganalytics.io/.default"| QueryLA
    AuthToken -.->|"monitor.azure.com/.default"| IngestSI

    %% Orchestration - Write
    CommitAPI --> DBCommit["db_commit_staff_review()"]
    DBCommit --> VerdictCheck{"verdict == 'suspected_scam'<br/>& flagged entities?"}
    VerdictCheck -->|"No (records = [])"| PubSI["publish_scamintel_records(records)"]
    VerdictCheck -->|"Yes: build ScamIntel_CL payloads"| PubSI
    PubSI -->|"Non-empty batch"| IngestSI["ingest_scamintel_records()<br/>LogsIngestionClient.upload()<br/>DCE + DCR (Custom-ScamIntel_CL)"]

    %% Sentinel Tables
    subgraph Sentinel["Microsoft Sentinel / Log Analytics Workspace"]
        TITable[("ThreatIntelIndicators<br/>(Microsoft TI Table)")]
        SITable[("ScamIntel_CL<br/>(Custom Indicators Table)")]
    end

    %% Table Read / Write Edges
    QueryLA ==>|"READ (KQL, 30d)"| TITable
    QueryLA ==>|"READ (KQL, 90d)"| SITable
    IngestSI ==>|"WRITE (DCR Ingestion)"| SITable
```

## 6. Deployment

### 6.1. Prerequisites

#### 6.1.1. Azure infra

The project uses the following Azure infra services:
- Microsoft Foundry
- Azure Container Registry (ACR)
- Azure Container Apps environment
- Azure Files NFS share
- Azure PostgresSQL flexible server
- Azure networking: virtual network, subnet, private DNS zone, private endpoint

> The project shared infra base is adapted to the [Agent 365 samples write-up](https://github.com/joetanx/mslab/tree/main/agent-365/samples)
>
> This should likely be consolidated in the future into a separate *AgentsLab* setup documentation

#### 6.1.2. PostgreSQL tables

Acquire an Entra access token for Azure Database for PostgreSQL, connect via `psql`, and create the required tables:

```bash
export PGPASSWORD=$(az account get-access-token --resource https://ossrdbms-aad.database.windows.net --query accessToken -o tsv)

psql -h <postgres-fqdn> -p 5432 -U <user-name> -d <dbname> -f pg-tables.sql
```

#### 6.1.3. Microsoft Sentinel (`ScamIntel_CL` Table, DCE, and DCR)

1. **Create the custom Log Analytics table `ScamIntel_CL`**:

```bash
az monitor log-analytics workspace table create -g "<ResourceGroupName>" -workspace-name "<WorkspaceName>" -n "ScamIntel_CL" \
  --plan Analytics --retention-time 90 --total-retention-time 180 \
  --columns \
    TimeGenerated=datetime \
    ReportEntityId=string \
    EntityType=string \
    EntityValue=string \
    EvidenceRef=string \
    Confidence=string \
    FirstObservedAt=datetime \
    LastObservedAt=datetime
```

2. **Create the Data Collection Endpoint (DCE)** and note its resource ID and `logsIngestion.endpoint` (`DCE_ENDPOINT`):

```bash
az monitor data-collection endpoint create \
  --resource-group "<ResourceGroupName>" \
  --location "<Location>" \
  --name "scamintel-dce" \
  --public-network-access Enabled

DCE_ID=$(az monitor data-collection endpoint show -g "<ResourceGroupName>" -n "scamintel-dce" --query id -o tsv)

export DCE_ENDPOINT=$(az monitor data-collection endpoint show -g "<ResourceGroupName>" -n "scamintel-dce" --query logsIngestion.endpoint -o tsv)
```

3. **Download and deploy the [scamintel-dcr.json](/scamintel-dcr.json) DCR ARM template** (matching `Custom-ScamIntel_CL` and linking to the DCE and Log Analytics workspace):


4. **Deploy the DCR and retrieve `immutableId` (`DCR_IMMUTABLE_ID`)**:

```bash
WORKSPACE_RSC_ID=$(az monitor log-analytics workspace show -g "<ResourceGroupName>" -n "<WorkspaceName>" --subscription "<subscription>" --query id -o tsv)

curl -sLO https://github.com/joetanx/scamintel/raw/refs/heads/main/scamintel-dcr.json

az deployment group create -g "<ResourceGroupName>" --template-file scamintel-dcr.json --parameters dataCollectionRuleName=scamintel-dcr location="$LOCATION" workspaceResourceId=$WORKSPACE_RSC_ID endpointResourceId=$DCE_ID

az monitor data-collection rule show -g "<ResourceGroupName>" -n "scamintel-dcr" --query immutableId -o tsv
```

#### 6.1.4. Identity and access

> draft notes here - to be updated

##### UAMI assignments

> Give the Container App's user-assigned managed identity `AcrPull` on ACR and model access on the Foundry resource. Configure the Agent blueprint's federated service connection for the Agent User; give that user query access to the workspace and `Monitoring Metrics Publisher` on the DCR.

##### Entra Agent Identity and Agent User

> a365 setup all -n $APP_DISPLAY_NAME
>
> az rest --method post --url "https://graph.microsoft.com/v1.0/users/microsoft.graph.agentUser" ....

##### Container Apps Easy Auth

> Configure browser login with Entra Easy Auth separately; it is not configured by [`containerapp.yaml`](containerapp.yaml). Ensure enabled intake webhooks can reach their routes without browser sign-in and use their own authentication.

#### 6.1.5. Telegram bot

> brief description of creating with bot with Telegram bot father

### 6.2. Deployment Steps

1. **Build & Push Image**:
   ```bash
   az acr build --registry $ACR_NAME --image scamintel:latest .
   ```
2. **Mount Application Files**: Upload `app.py` and `index.html` to the Azure Files NFS share mounted at `/app`.
3. **Deploy Container App**:
   ```bash
   envsubst < containerapp.yaml > /tmp/scamintel-aca.yaml
   az containerapp create --yaml /tmp/scamintel-aca.yaml
   ```
4. **Configure Easy Auth Excluded Paths**:
   Ensure `/`, `/health`, `/api/health`, `/api/messages`, and `/api/telegram/webhook` are excluded in Container Apps Easy Auth (`authConfigs` `excludedPaths`) and set unauthenticated requests to return `401` (`Return401`, or `AllowAnonymous` since `app.py` enforces `401` on protected `/api/*` routes) so the SPA shell at `/`, health probes, and external webhooks are reachable without interactive login, while unauthenticated `/api/*` calls return `401` and interactive Entra ID sign-in runs through `/.auth/login/aad`.
5. **RBAC & Database Grants**:
   - **UAMI**: `AcrPull` on ACR, `Cognitive Services User` on Azure AI Foundry.
   - **Entra Agent User**: `Log Analytics Reader` and `Monitoring Metrics Publisher` on the Sentinel workspace/DCR, plus PostgreSQL Entra role grants on the `scamintel` database.
6. **Register Telegram Webhook**:
   ```bash
   curl -X POST "https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/setWebhook" \
     -d "url=https://<app-fqdn>/api/telegram/webhook" \
     -d "secret_token=${TELEGRAM_WEBHOOK_SECRET}"
   ```
