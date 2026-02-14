# KUMA MCP Server

This is tools for getting your AI agent into Kaspersky Unified Monitoring and Analysis System (or smth like this).


## How to install

1) Clone repo via `git`
2) Create venv in repo folder with ur preferred tool (mine is `uv`)
3) install all reqiurements from `reqiurements.txt`
4) Add configuration to your agent (see below)

### Agent configuration

Here I write for u - lazy guys - how to configure this fuck into your CLI client

#### GATHER YOUR CREDENTIALS FROM KUMA

- U go into ur kuma page
- Openening Netowork tab from ur Devtools
- Logging in and going into Events tab
- Look in network for response with `events` word at the end (i rly dont remeber what exactly tbh)
- Get the raw togglers for headers and Cookies
- Get from there two veriables `XSRF-TOKEN` and on the next to this parameter line u will find Cookies with `XSRF-TOKEN=...; kuma_m_sid=...`
- Save this values for your agent

##### Codex MCP configuration

Here is simple example of configuration for mcp for `codex` agent:

```toml
[mcp_servers.kuma]
command = "<PATH TO YOUR GIT FOLDER>/.venv/bin/python"
args = ["<PATH TO YOUR GIT FOLDER>/server.py"]
env = {
  KUMA_URL = "https://<API ADDRESS FOR YOUR KUMA INSTANSE>:7220",
  KUMA_XSRF_TOKEN = "<xsrf-token>",
  KUMA_COOKIE = "XSRF-TOKEN=<different-xsrf-token>; kuma_m_sid=<session>",
  KUMA_INSECURE = "1",  # Added to allow do insecure http requests (when no trust in cert)
  KUMA_TRUST_ENV = "0", # If set to 0 - disables ALL ENV VARIABLES. Handy if u use them for proxing connection in terminal
}
```

> After this setup `codex` will be able to:
> - Launch SQL requests to Events tables
> - See all assets for your infrastructure
> - See alerts that was flagged in KUMA instanse

