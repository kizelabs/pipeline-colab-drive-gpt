"""OAuth-protected, read-only MCP proxy for the official Dokploy MCP server."""
from __future__ import annotations

import json
import os
import re
from contextlib import asynccontextmanager
from typing import Any
from urllib.parse import urlsplit

import httpx
import jwt
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from starlette.background import BackgroundTask


PUBLIC_BASE = os.environ.get("DOKPLOY_MCP_PUBLIC_BASE", "").rstrip("/")
ISSUER = os.environ.get("DOKPLOY_OAUTH_ISSUER", "").rstrip("/")
JWKS_URL = os.environ.get("DOKPLOY_OAUTH_JWKS", "").rstrip("/")
SUBJECTS = frozenset(x.strip() for x in os.environ.get("DOKPLOY_OAUTH_SUBJECTS", "").split(",") if x.strip())
SCOPE = os.environ.get("DOKPLOY_OAUTH_SCOPE", "dokploy.read").strip()
UPSTREAM = os.environ.get("DOKPLOY_MCP_UPSTREAM", "http://dokploy-mcp:3000/mcp")
API_KEY = os.environ.get("DOKPLOY_API_KEY", "")
ALLOWED_PROJECT_IDS = frozenset(x.strip() for x in os.environ.get("DOKPLOY_ALLOWED_PROJECT_IDS", "").split(",") if x.strip())
ALLOWED_ENVIRONMENT_IDS = frozenset(x.strip() for x in os.environ.get("DOKPLOY_ALLOWED_ENVIRONMENT_IDS", "").split(",") if x.strip())
ALLOWED_COMPOSE_IDS = frozenset(x.strip() for x in os.environ.get("DOKPLOY_ALLOWED_COMPOSE_IDS", "").split(",") if x.strip())
_SAFE_READ_TOOLS = frozenset({
    "project-all",
    "application-search",
    "environment-byProjectId",
    "compose-search",
    "compose-one",
    "compose-loadServices",
    "deployment-allByCompose",
})


def validate_config() -> None:
    if not PUBLIC_BASE.startswith("https://") or not urlsplit(PUBLIC_BASE).hostname:
        raise RuntimeError("DOKPLOY_MCP_PUBLIC_BASE must be a public HTTPS origin")
    if not ISSUER.startswith("https://") or not JWKS_URL.startswith("https://"):
        raise RuntimeError("DOKPLOY OAuth issuer and JWKS must use HTTPS")
    if not SUBJECTS or not SCOPE or not API_KEY:
        raise RuntimeError("OAuth subject, scope, and Dokploy API key must be configured")
    if not ALLOWED_PROJECT_IDS or not ALLOWED_COMPOSE_IDS:
        raise RuntimeError("Authorized Dokploy project and Compose IDs must be configured")
    if not ALLOWED_ENVIRONMENT_IDS:
        raise RuntimeError("Authorized Dokploy environment IDs must be configured")
    if urlsplit(UPSTREAM).hostname not in {"dokploy-mcp", "localhost"}:
        raise RuntimeError("MCP upstream must be a private service name")


validate_config()
_jwks = jwt.PyJWKClient(JWKS_URL, timeout=5)


def bearer(request: Request) -> str:
    value = request.headers.get("authorization", "")
    prefix, _, token = value.partition(" ")
    return token if prefix.lower() == "bearer" and len(token) <= 16384 else ""


def authorized(token: str) -> bool:
    if not token:
        return False
    try:
        key = _jwks.get_signing_key_from_jwt(token).key
        claims = jwt.decode(
            token,
            key,
            algorithms=["RS256", "ES256", "ES384"],
            issuer=ISSUER,
            audience=f"{PUBLIC_BASE}/mcp",
            options={"require": ["exp", "iss", "aud", "sub"]},
            leeway=5,
        )
        raw_scope = claims.get("scope", "")
        scopes = raw_scope.split() if isinstance(raw_scope, str) else raw_scope if isinstance(raw_scope, list) else []
        return claims.get("sub") in SUBJECTS and SCOPE in scopes
    except Exception:
        return False


def _redact(value: Any) -> Any:
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            normalized = re.sub(r"[^a-z0-9]", "", str(key).lower())
            if normalized in {"env", "environment", "buildargs", "composefile", "dockercompose", "buildsecrets", "previewbuildsecrets", "dockerAuth".lower()} or any(word in normalized for word in ("secret", "password", "token", "apikey", "privatekey", "accesskey")):
                result[key] = "[REDACTED]"
            else:
                result[key] = _redact(item)
        return result
    if isinstance(value, list):
        return [_redact(item) for item in value]
    if isinstance(value, str):
        if API_KEY:
            value = value.replace(API_KEY, "[REDACTED]")
        return re.sub(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+", r"\1[REDACTED]", value)
    return value


def _safe_tools(payload: Any) -> Any:
    if not isinstance(payload, dict):
        return payload
    result = payload.get("result")
    tools = result.get("tools") if isinstance(result, dict) else None
    if isinstance(tools, list):
        safe = [
            tool for tool in tools
            if isinstance(tool, dict)
            and isinstance(tool.get("annotations"), dict)
            and tool["annotations"].get("readOnlyHint") is True
            and tool.get("name") in _SAFE_READ_TOOLS
        ]
        result["tools"] = safe
    return payload


def _scope_tool_arguments(name: str, arguments: Any) -> dict[str, Any] | None:
    if not isinstance(arguments, dict):
        return None
    scoped = dict(arguments)
    if name in {"application-search", "compose-search", "environment-byProjectId"}:
        project_id = scoped.get("projectId")
        if project_id is None and len(ALLOWED_PROJECT_IDS) == 1:
            project_id = next(iter(ALLOWED_PROJECT_IDS))
            scoped["projectId"] = project_id
        if project_id not in ALLOWED_PROJECT_IDS:
            return None
    if name in {"compose-one", "compose-loadServices", "deployment-allByCompose"}:
        if scoped.get("composeId") not in ALLOWED_COMPOSE_IDS:
            return None
    return scoped


def _scope_document(document: Any, tool_name: str) -> Any:
    if not isinstance(document, dict):
        return document
    data = document.get("data")
    if tool_name == "project-all" and isinstance(data, list):
        document["data"] = [
            project for project in data
            if isinstance(project, dict) and project.get("projectId") in ALLOWED_PROJECT_IDS
        ]
    elif tool_name == "environment-byProjectId" and isinstance(data, list):
        document["data"] = [
            environment for environment in data
            if isinstance(environment, dict)
            and (environment.get("environmentId") or environment.get("id")) in ALLOWED_ENVIRONMENT_IDS
        ]
    elif tool_name == "environment-byProjectId" and isinstance(data, dict):
        if (data.get("environmentId") or data.get("id")) not in ALLOWED_ENVIRONMENT_IDS:
            document["data"] = None
    elif tool_name in {"application-search", "compose-search"} and isinstance(data, dict):
        items = data.get("items")
        if isinstance(items, list):
            data["items"] = [
                item for item in items
                if isinstance(item, dict)
                and (
                    item.get("projectId") in ALLOWED_PROJECT_IDS
                    or item.get("environmentId") in ALLOWED_ENVIRONMENT_IDS
                )
            ]
            data["total"] = len(data["items"])
    return document


def _scope_result(payload: Any, method: str | None, tool_name: str | None) -> Any:
    if not isinstance(payload, dict):
        return payload
    if method == "tools/list":
        payload = _safe_tools(payload)
    elif method == "tools/call" and tool_name:
        result = payload.get("result")
        if isinstance(result, dict) and isinstance(result.get("structuredContent"), dict):
            result["structuredContent"] = _scope_document(result["structuredContent"], tool_name)
        content = result.get("content") if isinstance(result, dict) else None
        if isinstance(content, list):
            for item in content:
                if not isinstance(item, dict) or not isinstance(item.get("text"), str):
                    continue
                try:
                    document = json.loads(item["text"])
                except (TypeError, ValueError):
                    continue
                item["text"] = json.dumps(_scope_document(document, tool_name), separators=(",", ":"))
    return _redact(payload)


def _transform_sse(raw: bytes, method: str | None, tool_name: str | None) -> bytes:
    lines = raw.decode("utf-8", errors="replace").splitlines()
    transformed = []
    for line in lines:
        if line.startswith("data:"):
            value = line[5:].lstrip()
            try:
                payload = json.loads(value)
            except (TypeError, ValueError):
                if API_KEY:
                    value = value.replace(API_KEY, "[REDACTED]")
                value = re.sub(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+", r"\1[REDACTED]", value)
            else:
                value = json.dumps(_scope_result(payload, method, tool_name), separators=(",", ":"))
            transformed.append("data: " + value)
        else:
            transformed.append(line)
    return ("\n".join(transformed) + "\n\n").encode("utf-8")


def _rpc_error(message_id: Any, code: int, message: str) -> JSONResponse:
    return JSONResponse({"jsonrpc": "2.0", "id": message_id, "error": {"code": code, "message": message}})


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.client = httpx.AsyncClient(timeout=httpx.Timeout(120.0, connect=10.0), follow_redirects=False)
    yield
    await app.state.client.aclose()


app = FastAPI(title="Kizelabs Dokploy MCP Gateway", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


@app.middleware("http")
async def hardening(request: Request, call_next):
    host = request.headers.get("host", "").lower()
    if host != urlsplit(PUBLIC_BASE).netloc.lower():
        return JSONResponse({"detail": "Host not allowed"}, status_code=403)
    if request.url.path == "/mcp":
        if not authorized(bearer(request)):
            metadata = f'{PUBLIC_BASE}/.well-known/oauth-protected-resource/mcp'
            return JSONResponse(
                {"detail": "Unauthorized"},
                status_code=401,
                headers={"WWW-Authenticate": f'Bearer resource_metadata="{metadata}", scope="{SCOPE}"'},
            )
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.get("/healthz")
async def health():
    return {"status": "ok"}


@app.get("/.well-known/oauth-protected-resource/mcp")
async def resource_metadata():
    return {
        "resource": f"{PUBLIC_BASE}/mcp",
        "authorization_servers": [ISSUER],
        "scopes_supported": [SCOPE],
        "bearer_methods_supported": ["header"],
    }


@app.api_route("/mcp", methods=["GET", "POST", "DELETE"])
async def mcp(request: Request):
    message: dict[str, Any] | None = None
    tool_name: str | None = None
    if request.method == "POST":
        raw = await request.body()
        if len(raw) > 1_048_576:
            return JSONResponse({"detail": "MCP message too large"}, status_code=413)
        try:
            parsed = json.loads(raw)
            if not isinstance(parsed, dict) or parsed.get("jsonrpc") != "2.0":
                raise ValueError
            message = parsed
        except Exception:
            return _rpc_error(None, -32700, "Invalid JSON-RPC")
        if message.get("method") == "tools/call":
            params = message.get("params") or {}
            if not isinstance(params, dict):
                return JSONResponse({
                    "jsonrpc": "2.0",
                    "id": message.get("id"),
                    "result": {
                        "isError": True,
                        "content": [{"type": "text", "text": "Invalid tool call parameters."}],
                    },
                })
            tool_name = params.get("name") if isinstance(params, dict) else None
            # ChatGPT may cache tool discovery across gateway restarts or route
            # discovery and calls to different workers. Enforce the pinned,
            # reviewed read-only allowlist directly instead of relying on
            # process-local state populated by a prior tools/list request.
            if not isinstance(tool_name, str) or tool_name not in _SAFE_READ_TOOLS:
                return JSONResponse({
                    "jsonrpc": "2.0",
                    "id": message.get("id"),
                    "result": {
                        "isError": True,
                        "content": [{"type": "text", "text": "This gateway permits approved read-only tools for authorized Dokploy projects only."}],
                    },
                })
            arguments = _scope_tool_arguments(tool_name, params.get("arguments") or {})
            if arguments is None:
                return JSONResponse({
                    "jsonrpc": "2.0",
                    "id": message.get("id"),
                    "result": {
                        "isError": True,
                        "content": [{"type": "text", "text": "The requested project or Compose resource is outside the authorized scope."}],
                    },
                })
            params["arguments"] = arguments
            message["params"] = params
            raw = json.dumps(message, separators=(",", ":")).encode()
        body = raw
    else:
        body = b""

    ignored = {"host", "content-length", "connection", "authorization"}
    headers = {key: value for key, value in request.headers.items() if key.lower() not in ignored}
    headers["accept"] = "application/json, text/event-stream"
    upstream_request = request.app.state.client.build_request(
        request.method,
        UPSTREAM,
        params=request.query_params,
        content=body,
        headers=headers,
    )
    try:
        upstream = await request.app.state.client.send(upstream_request, stream=True)
    except Exception:
        return JSONResponse({"detail": "Dokploy MCP upstream unavailable"}, status_code=502)

    content_type = upstream.headers.get("content-type", "application/octet-stream")
    response_headers = {
        key: value for key, value in upstream.headers.items()
        if key.lower() in {"mcp-session-id", "mcp-protocol-version", "retry-after"}
    }
    if "text/event-stream" in content_type.lower() and request.method != "POST":
        return StreamingResponse(upstream.aiter_bytes(), status_code=upstream.status_code, media_type="text/event-stream", headers=response_headers, background=BackgroundTask(upstream.aclose))
    try:
        raw_response = await upstream.aread()
    finally:
        await upstream.aclose()
    if "text/event-stream" in content_type.lower():
        raw_response = _transform_sse(raw_response, message.get("method") if message else None, tool_name)
        return Response(raw_response, status_code=upstream.status_code, media_type="text/event-stream", headers=response_headers)
    if "json" in content_type.lower():
        try:
            payload = json.loads(raw_response)
            payload = _scope_result(payload, message.get("method") if message else None, tool_name)
            return JSONResponse(payload, status_code=upstream.status_code, headers=response_headers)
        except Exception:
            pass
    if API_KEY:
        raw_response = raw_response.replace(API_KEY.encode(), b"[REDACTED]")
    return Response(raw_response, status_code=upstream.status_code, media_type=content_type, headers=response_headers)
