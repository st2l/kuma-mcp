import json
import os
from typing import Any, Dict, Optional

import httpx
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("kuma-mcp")


def _env_bool(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _build_headers() -> Dict[str, str]:
    headers = {
        "Accept": "application/json, text/plain, */*",
        "Content-Type": "application/json",
    }

    xsrf = os.getenv("KUMA_XSRF_TOKEN")
    if xsrf:
        headers["x-xsrf-token"] = xsrf

    cookie = os.getenv("KUMA_COOKIE")
    if cookie:
        headers["Cookie"] = cookie

    origin = os.getenv("KUMA_ORIGIN")
    if origin:
        headers["Origin"] = origin

    referer = os.getenv("KUMA_REFERER")
    if referer:
        headers["Referer"] = referer

    return headers


def _client() -> httpx.Client:
    base_url = os.getenv("KUMA_URL")
    if not base_url:
        raise RuntimeError("KUMA_URL is required (e.g., https://10.15.100.22:7220)")

    verify = not _env_bool("KUMA_INSECURE", default=False)
    trust_env = _env_bool("KUMA_TRUST_ENV", default=False)

    return httpx.Client(
        base_url=base_url,
        verify=verify,
        http2=True,
        timeout=30.0,
        trust_env=trust_env,
    )


def _request(
    method: str,
    path: str,
    params: Optional[Dict[str, Any]] = None,
    json_body: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    if not path.startswith("/"):
        path = "/" + path

    headers = _build_headers()
    with _client() as client:
        response = client.request(
            method=method.upper(),
            url=path,
            headers=headers,
            params=params,
            json=json_body,
        )

    content_type = response.headers.get("content-type", "")
    data: Dict[str, Any] = {
        "status": response.status_code,
        "headers": dict(response.headers),
    }

    if "application/json" in content_type:
        try:
            data["json"] = response.json()
        except json.JSONDecodeError:
            data["text"] = response.text
    else:
        data["text"] = response.text

    return data


@mcp.tool()
def kuma_request(
    method: str,
    path: str,
    params: Optional[Dict[str, Any]] = None,
    json_body: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Generic request helper for KUMA private API."""

    return _request(method=method, path=path, params=params, json_body=json_body)


@mcp.tool()
def kuma_get_clusters() -> Dict[str, Any]:
    """Fetch clusters via /api/private/services/clusters."""

    return _request(method="GET", path="/api/private/services/clusters")


@mcp.tool()
def kuma_assets_search(query: str) -> Dict[str, Any]:
    """Search assets by query string via /api/private/assets/search?query=..."""

    return _request(
        method="GET",
        path="/api/private/assets/search",
        params={"query": query},
    )


@mcp.tool()
def kuma_events_query(
    sql: str,
    period_from: int,
    period_to: int,
    cluster_id: str,
    relative: Optional[str] = None,
) -> Dict[str, Any]:
    """Run a threat-hunting SQL query via /api/private/events/."""

    payload: Dict[str, Any] = {
        "sql": sql,
        "period": {
            "from": period_from,
            "to": period_to,
            "relative": relative,
        },
        "clusterID": cluster_id,
    }

    return _request(
        method="POST",
        path="/api/private/events/",
        json_body=payload,
    )


@mcp.tool()
def kuma_sql_asset_ids(asset_ids: list[str]) -> str:
    """Build a WHERE clause matching asset IDs across device/source/destination fields."""

    ids = ",".join(f"'{i}'" for i in asset_ids)
    return (
        f"(DeviceAssetID IN ({ids}) OR DeviceExternalID IN ({ids}) "
        f"OR SourceAssetID IN ({ids}) OR DestinationAssetID IN ({ids}))"
    )


@mcp.tool()
def kuma_sql_ip_list(ips: list[str]) -> str:
    """Build a WHERE clause matching IPs across device/source/destination address fields."""

    ip_list = ",".join(f"'{i}'" for i in ips)
    return (
        f"(DeviceAddress IN ({ip_list}) OR SourceAddress IN ({ip_list}) "
        f"OR DestinationAddress IN ({ip_list}))"
    )


@mcp.tool()
def kuma_sql_raw_match(regex: str) -> str:
    """Build a WHERE clause using ClickHouse match() on Raw."""

    return f"match(Raw, '{regex}')"


@mcp.tool()
def kuma_events_by_asset_ids(
    asset_ids: list[str],
    period_from: int,
    period_to: int,
    cluster_id: str,
    limit: int = 200,
    order_desc: bool = True,
) -> Dict[str, Any]:
    """Threat-hunting helper: query events by asset IDs."""

    where = kuma_sql_asset_ids(asset_ids)
    order = "DESC" if order_desc else "ASC"
    sql = f"SELECT * FROM events WHERE {where} ORDER BY Timestamp {order} LIMIT {limit}"
    return kuma_events_query(
        sql=sql,
        period_from=period_from,
        period_to=period_to,
        cluster_id=cluster_id,
    )


@mcp.tool()
def kuma_events_by_ips(
    ips: list[str],
    period_from: int,
    period_to: int,
    cluster_id: str,
    limit: int = 200,
    order_desc: bool = True,
) -> Dict[str, Any]:
    """Threat-hunting helper: query events by IPs."""

    where = kuma_sql_ip_list(ips)
    order = "DESC" if order_desc else "ASC"
    sql = f"SELECT * FROM events WHERE {where} ORDER BY Timestamp {order} LIMIT {limit}"
    return kuma_events_query(
        sql=sql,
        period_from=period_from,
        period_to=period_to,
        cluster_id=cluster_id,
    )


@mcp.tool()
def kuma_events_process_create_linux(
    device_ip: str,
    period_from: int,
    period_to: int,
    cluster_id: str,
    limit: int = 500,
) -> Dict[str, Any]:
    """Threat-hunting helper: Linux process creation events on a host (KESL)."""

    where = f"DeviceAddress = '{device_ip}' AND Raw != '' AND match(Raw, 'ProcessCreate')"
    sql = (
        "SELECT Timestamp, Raw FROM events "
        f"WHERE {where} ORDER BY Timestamp DESC LIMIT {limit}"
    )
    return kuma_events_query(
        sql=sql,
        period_from=period_from,
        period_to=period_to,
        cluster_id=cluster_id,
    )


@mcp.tool()
def kuma_events_file_change(
    device_ip: str,
    period_from: int,
    period_to: int,
    cluster_id: str,
    limit: int = 500,
) -> Dict[str, Any]:
    """Threat-hunting helper: file change events on a host."""

    where = f"DeviceAddress = '{device_ip}' AND Raw != '' AND match(Raw, 'FileChange')"
    sql = (
        "SELECT Timestamp, Raw FROM events "
        f"WHERE {where} ORDER BY Timestamp DESC LIMIT {limit}"
    )
    return kuma_events_query(
        sql=sql,
        period_from=period_from,
        period_to=period_to,
        cluster_id=cluster_id,
    )


@mcp.tool()
def kuma_tasks_download_assets_all_tenants() -> Dict[str, Any]:
    """Trigger assets export task for all tenants (if enabled by permissions)."""

    return _request(
        method="GET",
        path="/api/private/tasks/download-assets-all-tenants",
    )


if __name__ == "__main__":
    mcp.run()
