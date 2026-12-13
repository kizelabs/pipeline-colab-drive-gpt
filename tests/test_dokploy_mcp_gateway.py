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

    def upstream(request):
        message = __import__("json").loads(request.content)
        if message["method"] == "tools/list":
            result = {"tools": [
                {"name": "application-list", "annotations": {"readOnlyHint": True}},
                {"name": "application-deploy", "annotations": {"readOnlyHint": False}},
                {"name": "environment-list", "annotations": {"readOnlyHint": True}},
            ]}
        else:
            result = {"content": [{"type": "text", "text": "API key should be hidden"}], "structuredContent": {"apiKey": "leaked", "name": "pipeline"}}
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": message.get("id"), "result": result})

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
    listing = client.post("/mcp", headers=headers, json=request)
    assert listing.status_code == 200
    assert [tool["name"] for tool in listing.json()["result"]["tools"]] == ["application-list", "environment-list"]

    denied = client.post("/mcp", headers=headers, json={
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "application-deploy", "arguments": {}},
    })
    assert denied.json()["result"]["isError"] is True

    read = client.post("/mcp", headers=headers, json={
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": "application-list", "arguments": {}},
    })
    assert read.status_code == 200
    assert read.json()["result"]["structuredContent"]["apiKey"] == "[REDACTED]"
    assert "Bearer [REDACTED]" in gateway._redact("Bearer fake-token")
