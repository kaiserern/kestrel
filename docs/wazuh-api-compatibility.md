# Wazuh-compatible API (read-only subset)

Alderson Fleet can serve a second port (`ALDFLEET_WAZUH_API_PORT=55000`, or `--wazuh-port 55000`) with a REST API shaped like the Wazuh API so existing Wazuh API scripts and dashboards can read agents, groups and the manager/cluster view without a rewrite. It is implemented in `alderson_fleet/manager/wazuh_api.py` and runs in the same process as the dashboard.

**It is a subset.** The endpoints listed below exist and return live Alderson Fleet data; anything else (rules, decoders, active response, `syscollector`, vulnerability endpoints, RBAC/run_as) returns 404. See "Not implemented" at the end.

## Authentication

Same convention as Wazuh: HTTP Basic credentials on `POST /security/user/authenticate`, then `Authorization: Bearer <token>` on every call. Credentials are the dashboard users (role `viewer` is enough; a disabled user is rejected).

```bash
TOKEN=$(curl -s -u admin:"$ADMIN_PASS" -X POST http://127.0.0.1:55000/security/user/authenticate | jq -r .data.token)
curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:55000/agents?status=active" | jq '.data.total_affected_items'
```

- Tokens are HS256 JWTs valid for 15 minutes (`exp` claim). The signing secret comes from `ALDFLEET_WAZUH_JWT_SECRET`, or is generated once and stored in the `meta` table (`wazuh_jwt_secret`), so all managers sharing the database accept each other's tokens.
- `POST /security/user/authenticate?raw=true` returns the bare token as `text/plain` (Wazuh's `raw` option).
- Missing/invalid/expired token → HTTP 401 with `{"title": "...", "detail": "...", "code": 401, "error": 1}`.
- Response envelope for reads: `{"data": {"affected_items": [...], "total_affected_items": N, "total_items": N, "failed_items": []}, "message": "...", "error": 0}`.

## Endpoints

| Method & path | Returns |
|---|---|
| `GET /` | API title, `api_version: "v1"`, hostname, version, `compatibility: "wazuh-api-subset"` |
| `GET /healthz` | `{"status": "ok", ...}` probe (no auth) |
| `POST /security/user/authenticate` | `{"data": {"token": "..."}}`; `?raw=true` → plain token text |
| `GET /manager/info` | manager name/hostname/type, version, `api_version`, site, node id |
| `GET /agents` | agent list. Query: `limit` (≤ 1000), `offset`, `status` (active/disconnected/never_connected/pending), `group`, `search`/`q` (host or id substring), `sort` (`±name`, `±id`, `±status`, `±dateAdd`, `±lastKeepAlive`, `±version`, `±group`) |
| `GET /agents/{agent_id}` | one agent; 404 when unknown |
| `GET /agents/summary/status` | `connection`: active / disconnected / never_connected / pending / total |
| `GET /agents/summary/os` | agent count per OS family |
| `GET /agents/outdated` | agents whose `agent_version` differs from the manager version |
| `GET /agents/groups` | groups with agent `count`, `merged_summary`, `config_summary` |
| `GET /agents/groups/{group_id}` | one group with its config JSON; 404 when unknown |
| `GET /cluster/status` | `enabled`, `running`, cluster name (= tenant) |
| `GET /cluster/nodes` | every registered manager: `name` (node id), `type` (`master` = scheduler leader, `worker` = standby), `version`, `ip`/`url`, `connection` (active/disconnected from heartbeat), `last_keep_alive` |
| `GET /cluster/health` | `n_expected_managers`, `n_connected_managers`, `n_active_managers`, `n_passive_managers`, `last_sync_time` |

### Agent object

```json
{
  "id": "vm-office-svc-24bff3",
  "name": "vm-office-svc",
  "ip": "any",
  "registerIP": "any",
  "status": "active",
  "os": {"name": "ubuntu", "version": "24.04", "platform": "ubuntu"},
  "version": "0.3.0",
  "group": ["lab"],
  "groups": ["lab"],
  "node_name": "manager-host",
  "manager": "fleet",
  "dateAdd": "2026-12-27T09:10:00+00:00",
  "lastKeepAlive": "2026-12-27T10:13:07+00:00",
  "site": "office",
  "alderson_status": "active",
  "alderson_heartbeat": "2026-12-27T10:13:07+00:00"
}
```

- `id` is the Alderson agent id (slug + hex), not a Wazuh `001`-style number. It is stable and works in `/agents/{id}`.
- `status`: `active` when the heartbeat is fresher than `ALDFLEET_AGENT_STALE_SEC`, `disconnected` when stale or revoked, `never_connected` when there was never a heartbeat.
- `ip` is `"any"` because agents keep no inbound listener and do not register an address; `site`, `alderson_status` and `alderson_heartbeat` are extra fields.
- `node_name` is the manager hostname; `manager` is the tenant label.

## Not implemented

- Rules, decoders, lists/CDB, active-response APIs, `syscollector`, SCA/vulnerability endpoints, `/security/users|roles|policies`, `/manager/configuration|stats|logs`, `/cluster/{node_id}/...`.
- `select`, `wait_for_complete`, `distinct`, `q` with Wazuh query syntax (only substring search), RBAC/`run_as`.
- Write operations (agent delete/restart, group assign) — read-only.

Anything that needs a write or a missing endpoint still uses Alderson Fleet's own API (`/v1/*` for agents, dashboard actions, `alderson-fleet` CLI) or the dashboard.

## Verified

On the lab manager (`127.0.0.1:55000`, same process as the dashboard on 8100): `POST /security/user/authenticate` with a dashboard admin returned a JWT; `/agents`, `/agents/summary/status`, `/agents/groups`, `/manager/info`, `/cluster/status` and `/cluster/nodes` returned the live agent `vm-office-svc` (group `lab`, OS `ubuntu 24.04`) and the registered managers with the scheduler leader marked as `master`. Unit/API tests live in `tests/test_ha_and_wazuh_api.py` (auth, expiry, tamper, filters, sorting, 404s, summary counts, cluster node types).
