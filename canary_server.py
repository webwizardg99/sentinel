#!/usr/bin/env python3
"""
SENTINEL Canary Token Server
HTTP canary on port 8181 — any hit on /canary/<token> triggers an alert
Logs to /home/wizardg/sentinel/logs/canary.json
"""
import json
import hashlib
import secrets
import os
from datetime import datetime, timezone
from pathlib import Path
from aiohttp import web

LOG_FILE = Path("/home/wizardg/sentinel/logs/canary.json")
TOKEN_FILE = Path("/home/wizardg/sentinel/canary_tokens.json")
LOG_FILE.parent.mkdir(parents=True, exist_ok=True)

_tokens: dict = {}


def _load_tokens():
    global _tokens
    if TOKEN_FILE.exists():
        _tokens = json.loads(TOKEN_FILE.read_text())


def _save_tokens():
    TOKEN_FILE.write_text(json.dumps(_tokens, indent=2))


def _log(event: dict):
    event["@timestamp"] = datetime.now(timezone.utc).isoformat()
    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(event) + "\n")


async def trigger_canary(request: web.Request):
    token = request.match_info["token"]
    meta = _tokens.get(token, {"label": "unknown", "type": "http"})
    ip = request.headers.get("X-Forwarded-For", request.remote)

    event = {
        "event_type": "canary_trigger",
        "token": token,
        "label": meta.get("label", "unknown"),
        "canary_type": meta.get("type", "http"),
        "ip": ip,
        "ua": request.headers.get("User-Agent", ""),
        "path": str(request.url),
    }
    _log(event)
    print(f"[CANARY] TRIGGERED: {meta.get('label')} from {ip}")

    # Return a 1x1 transparent GIF (looks like a tracking pixel)
    gif = b"\x47\x49\x46\x38\x39\x61\x01\x00\x01\x00\x80\x00\x00\xff\xff\xff\x00\x00\x00\x21\xf9\x04\x00\x00\x00\x00\x00\x2c\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02\x44\x01\x00\x3b"
    return web.Response(body=gif, content_type="image/gif")


async def create_token(request: web.Request):
    """POST /api/canary/create  body: {"label": "...", "type": "http|doc|dns"}"""
    try:
        data = await request.json()
    except Exception:
        return web.json_response({"error": "invalid json"}, status=400)

    token = secrets.token_urlsafe(16)
    _tokens[token] = {
        "label": data.get("label", "unnamed"),
        "type": data.get("type", "http"),
        "created": datetime.now(timezone.utc).isoformat(),
    }
    _save_tokens()

    base_url = request.url.origin()
    return web.json_response({
        "token": token,
        "url": f"{base_url}/canary/{token}",
        "label": _tokens[token]["label"],
        "type": _tokens[token]["type"],
    })


async def list_tokens(request: web.Request):
    return web.json_response({"tokens": [
        {"token": k, **v} for k, v in _tokens.items()
    ]})


async def delete_token(request: web.Request):
    token = request.match_info["token"]
    _tokens.pop(token, None)
    _save_tokens()
    return web.json_response({"ok": True})


async def get_triggers(request: web.Request):
    """Return recent canary trigger events from log"""
    if not LOG_FILE.exists():
        return web.json_response([])
    lines = LOG_FILE.read_text().strip().splitlines()[-200:]
    events = []
    for line in lines:
        try:
            events.append(json.loads(line))
        except Exception:
            pass
    events.sort(key=lambda e: e.get("@timestamp", ""), reverse=True)
    return web.json_response(events[:50])


def create_app():
    _load_tokens()
    app = web.Application()
    app.router.add_get("/canary/{token}", trigger_canary)
    app.router.add_post("/api/canary/create", create_token)
    app.router.add_get("/api/canary/list", list_tokens)
    app.router.add_delete("/api/canary/{token}", delete_token)
    app.router.add_get("/api/canary/triggers", get_triggers)
    return app


if __name__ == "__main__":
    print("[SENTINEL] Canary Token Server — port 8181")
    web.run_app(create_app(), host="0.0.0.0", port=8181, access_log=None)
