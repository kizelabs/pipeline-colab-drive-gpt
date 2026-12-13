import os
import sys
from types import SimpleNamespace

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

os.environ.setdefault("DOKPLOY_MCP_PUBLIC_BASE", "https://dokploy-mcp.kizelabs.biz.id")
os.environ.setdefault("DOKPLOY_OAUTH_ISSUER", "https://auth.kizelabs.biz.id/oidc")
os.environ.setdefault("DOKPLOY_OAUTH_JWKS", "https://auth.kizelabs.biz.id/oidc/jwks")
os.environ.setdefault("DOKPLOY_OAUTH_SUBJECTS", "accepted-member-subject")
os.environ.setdefault("DOKPLOY_OAUTH_SCOPE", "dokploy.read")
os.environ.setdefault("DOKPLOY_API_KEY", "server-side-test-only-secret")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "dokploy_mcp_gateway"))
import app as gateway


class FakeJwks:
    def __init__(self, key):
        self.key = key

    def get_signing_key_from_jwt(self, token):
        return SimpleNamespace(key=self.key)


def test_oauth_gate_and_read_only_filtering(monkeypatch):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    monkeypatch.setattr(gateway, "_jwks", FakeJwks(private_key.public_key()))
    monkeypatch.setattr(gateway, "ALLOWED_PROJECT_IDS", frozenset({"project-allowed"}))
    monkeypatch.setattr(gateway, "ALLOWED_ENVIRONMENT_IDS", frozenset({"environment-allowed"}))
    monkeypatch.setattr(gateway, "ALLOWED_COMPOSE_IDS", frozenset({"compose-allowed"}))
    forwarded_calls = []

    def upstream(request):
        message = __import__("json").loads(request.content)
        method = message["method"]
        if method == "tools/list":
            result = {"tools": [
                {"name": "project-all", "annotations": {"readOnlyHint": True}},
                {"name": "application-search", "annotations": {"readOnlyHint": True}},
                {"name": "application-deploy", "annotations": {"readOnlyHint": False}},
                {"name": "server-all", "annotations": {"readOnlyHint": True}},
            ]}
        else:
            params = message.get("params", {})
            forwarded_calls.append(params)
            if params.get("name") == "project-all":
                result = {
                    "content": [{
                        "type": "text",
                        "text": __import__("json").dumps({
                            "success": True,
                            "data": [
                                {"projectId": "project-allowed"},
                                {"projectId": "project-other"},
                            ],
                        }),
                    }],
                    "structuredContent": {"apiKey": "leaked"},
                }
            else:
                result = {"content": [{"type": "text", "text": "API key should be hidden"}], "structuredContent": {"apiKey": "leaked", "name": "pipeline"}}
        response = {"jsonrpc": "2.0", "id": message.get("id"), "result": result}
        event = "event: message\ndata: " + __import__("json").dumps(response) + "\n\n"
        return httpx.Response(200, content=event, headers={"content-type": "text/event-stream"})

    gateway.app.state.client = httpx.AsyncClient(transport=httpx.MockTransport(upstream))
    client = TestClient(gateway.app, base_url="https://dokploy-mcp.kizelabs.biz.id")
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}

    assert client.post("/mcp", json=request).status_code == 401
    token = jwt.encode({
        "iss": gateway.ISSUER,
        "aud": f"{gateway.PUBLIC_BASE}/mcp",
        "sub": "accepted-member-subject",
        "scope": "openid dokploy.read",
        "exp": 4_102_444_800,
    }, private_key, algorithm="RS256")
    headers = {"Authorization": f"Bearer {token}"}

    # Read-only calls must remain valid when the client has cached tool
    # discovery and a fresh worker has not seen tools/list yet.
    cold_start_read = client.post("/mcp", headers=headers, json={
        "jsonrpc": "2.0", "id": 7, "method": "tools/call",
        "params": {"name": "project-all", "arguments": {}},
    })
    assert cold_start_read.status_code == 200

    listing = client.post("/mcp", headers=headers, json=request)
    assert listing.status_code == 200
    listed_payload = __import__("json").loads(listing.text.split("data: ", 1)[1].strip())
    assert [tool["name"] for tool in listed_payload["result"]["tools"]] == ["project-all", "application-search"]

    denied = client.post("/mcp", headers=headers, json={
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "application-deploy", "arguments": {}},
    })
    assert denied.json()["result"]["isError"] is True

    denied_unapproved_read = client.post("/mcp", headers=headers, json={
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": "server-all", "arguments": {}},
    })
    assert denied_unapproved_read.json()["result"]["isError"] is True

    denied_other_project = client.post("/mcp", headers=headers, json={
        "jsonrpc": "2.0", "id": 4, "method": "tools/call",
        "params": {"name": "application-search", "arguments": {"projectId": "project-other"}},
    })
    assert denied_other_project.json()["result"]["isError"] is True

    read = client.post("/mcp", headers=headers, json={
        "jsonrpc": "2.0", "id": 5, "method": "tools/call",
        "params": {"name": "project-all", "arguments": {}},
    })
    assert read.status_code == 200
    read_payload = __import__("json").loads(read.text.split("data: ", 1)[1].strip())
    project_data = __import__("json").loads(read_payload["result"]["content"][0]["text"])
    assert [item["projectId"] for item in project_data["data"]] == ["project-allowed"]
    assert read_payload["result"]["structuredContent"]["apiKey"] == "[REDACTED]"

    scoped_search = client.post("/mcp", headers=headers, json={
        "jsonrpc": "2.0", "id": 6, "method": "tools/call",
        "params": {"name": "application-search", "arguments": {}},
    })
    assert scoped_search.status_code == 200
    assert forwarded_calls[-1]["arguments"]["projectId"] == "project-allowed"
    assert "Bearer [REDACTED]" in gateway._redact("Bearer fake-token")
