# Input schemas

## Analyzer (`artex_hunt`)

All inputs are JSON Lines, one event per line, with an ISO 8601 UTC `ts`. Map your SIEM export to these fields.

**Web access log** (`--web`): IIS, Apache/Nginx, App Service, Application Gateway, WAF

| Field | Example |
|---|---|
| `ts` | `2026-12-10T09:21:00.110Z` |
| `client_ip` | `203.0.113.66` (use the real client IP, not the load balancer's) |
| `method` | `GET` |
| `path` | `/api/v1/users` |
| `status` | `404` |
| `user_agent` | `artex-enrich/1.0` |

**Entra service principal sign-ins** (`--spn`): `AADServicePrincipalSignInLogs` / `EntraIdSpnSignInEvents`

| Field | Example |
|---|---|
| `ts`, `ip` | |
| `app_id`, `app_name` | `Invoice-Sync` |
| `result_code` | `0`, `7000215`, `7000222` |

**Entra audit** (`--audit`): `AuditLogs`, flattened

| Field | Example |
|---|---|
| `ts` | |
| `operation` | `Add service principal credentials`, `Add member to role` |
| `actor`, `actor_type` | `Invoice-Sync`, `app` |
| `target` | `Invoice-Sync` |
| `role` | `Global Administrator` (role events only) |

**Process creation** (`--proc`): Sysmon 1, Security 4688, Defender `DeviceProcessEvents`, auditd

| Field | Example |
|---|---|
| `ts`, `host` | `WEB-01` |
| `parent` | `C:\Windows\System32\inetsrv\w3wp.exe` |
| `image` | `C:\Windows\System32\cmd.exe` |
| `cmdline` | `cmd.exe /c whoami /all` |

## Sigma rules

Rules use standard Sigma field names where they exist (`cs-user-agent`, `c-ip`, `cs-host`,
`ParentImage`, `CommandLine`, `ResultType`). Two rules use fields you'll need to map:

- `azure_app_self_assigns_global_admin.yml` expects a flattened AuditLogs record with
  `InitiatedByType` (`app` or `user`) and `RoleName`.
- `proxy_server_to_llm_api.yml` expects a `src-segment` field (`server` / `workstation`)
  from your asset inventory enrichment.
