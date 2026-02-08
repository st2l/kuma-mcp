# kuma-mcp

MCP server to access KUMA private API over HTTP/2.

## Setup

1) Create a venv and install dependencies:

```bash
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
```

2) Export required environment variables:

```bash
export KUMA_URL="https://10.15.100.22:7220"
export KUMA_XSRF_TOKEN="<xsrf-token>"
export KUMA_COOKIE="XSRF-TOKEN=<xsrf-token>; kuma_m_sid=<session>"
```

Optional env vars:

- `KUMA_INSECURE=1` to skip TLS verification (self-signed).
- `KUMA_TRUST_ENV=1` to allow proxy env vars (default: disabled).
- `KUMA_ORIGIN` and `KUMA_REFERER` to match browser headers if needed.

3) Run the server:

```bash
python server.py
```

## MCP tools

- `kuma_get_clusters()`
- `kuma_assets_search(query)`
- `kuma_events_query(sql, period_from, period_to, cluster_id, relative)`
- `kuma_request(method, path, params, json_body)`
- `kuma_sql_asset_ids(asset_ids)`
- `kuma_sql_ip_list(ips)`
- `kuma_sql_raw_match(regex)`
- `kuma_events_by_asset_ids(asset_ids, period_from, period_to, cluster_id, limit, order_desc)`
- `kuma_events_by_ips(ips, period_from, period_to, cluster_id, limit, order_desc)`
- `kuma_events_process_create_linux(device_ip, period_from, period_to, cluster_id, limit)`
- `kuma_events_file_change(device_ip, period_from, period_to, cluster_id, limit)`
- `kuma_tasks_download_assets_all_tenants()`

## Codex MCP config example

Add something like this to your MCP server config (path depends on your Codex setup):

```json
{
  "mcpServers": {
    "kuma": {
      "command": "python",
      "args": ["/home/st2l/Documents/ctf/polygon/Team-9/kuma-mcp/server.py"],
      "env": {
        "KUMA_URL": "https://10.15.100.22:7220",
        "KUMA_XSRF_TOKEN": "<xsrf-token>",
        "KUMA_COOKIE": "XSRF-TOKEN=<xsrf-token>; kuma_m_sid=<session>",
        "KUMA_INSECURE": "1",
        "KUMA_TRUST_ENV": "0"
      }
    }
  }
}
```

## What you need to provide

- Base URL: `KUMA_URL`
- Auth: `KUMA_XSRF_TOKEN` and `KUMA_COOKIE` (XSRF + session cookie)
- TLS policy: `KUMA_INSECURE=1` if self-signed
- Proxy policy: `KUMA_TRUST_ENV=0` to force no proxy (recommended)

If access fails, ensure the cookies/tokens are current and match the active KUMA session.
