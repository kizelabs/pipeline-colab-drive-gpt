import json
import os
import stat
from pathlib import Path

import httpx
import pytest
from fastapi.responses import RedirectResponse
from fastapi.testclient import TestClient

from scripts.drive_picker_setup import (
    DRIVE_API,
    GOOGLE_DRIVE_FILE_SCOPE,
    SetupConfig,
    SetupError,
    _new_google_client,
    create_app,
    load_config,
    verify_selected_folder,
)


OWNER = "owner@example.com"
FOLDER = "deliverables-folder-123"


def config(tmp_path):
    return SetupConfig(
        client_id="desktop-client.apps.googleusercontent.com",
        client_secret="local-client-secret",
        picker_api_key="restricted-picker-api-key",
        project_number="1234567890",
        owner_email=OWNER,
        expected_folder_id=FOLDER,
        output_path=tmp_path / "private" / "studio-drive-oauth.json",
    )


class FakeGoogleOAuth:
    def __init__(self, token=None):
        self.token = token or {
            "access_token": "short-lived-access-token",
            "refresh_token": "long-lived-refresh-token",
            "scope": f"openid email {GOOGLE_DRIVE_FILE_SCOPE}",
            "userinfo": {"email": OWNER, "email_verified": True},
        }
        self.start_args = None

    async def authorize_redirect(self, request, redirect_uri, **kwargs):
        self.start_args = {"redirect_uri": redirect_uri, **kwargs}
        return RedirectResponse("https://accounts.google.com/authorize", status_code=302)

    async def authorize_access_token(self, request):
        return self.token


def test_authlib_registration_uses_drive_file_and_pkce_s256(tmp_path):
    google = _new_google_client(config(tmp_path))
    assert google.client_kwargs["code_challenge_method"] == "S256"
    assert GOOGLE_DRIVE_FILE_SCOPE in google.client_kwargs["scope"]
    assert "openid" in google.client_kwargs["scope"]


def test_authorization_requests_offline_owner_consent_and_redirect(tmp_path):
    google = FakeGoogleOAuth()
    client = TestClient(create_app(config(tmp_path), oauth_client=google), base_url="http://127.0.0.1:8765")
    response = client.get("/start", follow_redirects=False)
    assert response.status_code == 302
    assert google.start_args == {
        "redirect_uri": "http://127.0.0.1:8765",
        "access_type": "offline",
        "prompt": "consent",
        "login_hint": OWNER,
    }


def test_picker_gets_only_ephemeral_access_token_and_success_writes_private_refresh_file(tmp_path):
    cfg = config(tmp_path)
    google = FakeGoogleOAuth()
    calls = []

    def verify(access_token, folder_id, owner_email):
        calls.append((access_token, folder_id, owner_email))
        return {"id": folder_id, "name": "Deliverables"}

    client = TestClient(
        create_app(cfg, oauth_client=google, folder_verifier=verify),
        base_url="http://127.0.0.1:8765",
    )
    callback = client.get("/", params={"code": "oauth-code", "state": "oauth-state"}, follow_redirects=False)
    assert callback.status_code == 303
    assert callback.headers["location"] == "/picker"
    cookie = client.cookies.get("studio_drive_picker")
    assert cookie and "short-lived-access-token" not in cookie and "long-lived-refresh-token" not in cookie

    settings = client.get("/picker-config").json()
    assert settings["access_token"] == "short-lived-access-token"
    assert settings["expected_folder_id"] == FOLDER
    assert "refresh_token" not in settings and "client_secret" not in settings
    assert "long-lived-refresh-token" not in client.get("/picker").text

    response = client.post(
        "/complete",
        json={"folder_id": FOLDER},
        headers={"Origin": "http://127.0.0.1:8765", "X-Studio-CSRF": settings["csrf"]},
    )
    assert response.status_code == 200
    assert response.json() == {"status": "credentials_created"}
    assert "long-lived-refresh-token" not in response.text
    assert calls == [("short-lived-access-token", FOLDER, OWNER)]
    assert cfg.output_path.is_file()
    assert stat.S_IMODE(cfg.output_path.stat().st_mode) == 0o600
    saved = json.loads(cfg.output_path.read_text())
    assert saved == {
        "client_id": cfg.client_id,
        "client_secret": cfg.client_secret,
        "refresh_token": "long-lived-refresh-token",
    }
    assert "access_token" not in saved


def test_callback_rejects_non_owner_without_persisting_credentials(tmp_path):
    token = {
        "access_token": "short-lived-access-token",
        "refresh_token": "long-lived-refresh-token",
        "scope": f"openid email {GOOGLE_DRIVE_FILE_SCOPE}",
        "userinfo": {"email": "other@example.com", "email_verified": True},
    }
    client = TestClient(
        create_app(config(tmp_path), oauth_client=FakeGoogleOAuth(token)),
        base_url="http://127.0.0.1:8765",
    )
    response = client.get("/", params={"code": "oauth-code", "state": "oauth-state"})
    assert response.status_code == 403
    assert not config(tmp_path).output_path.exists()


def test_wrong_folder_and_missing_csrf_do_not_write_credentials(tmp_path):
    cfg = config(tmp_path)
    client = TestClient(
        create_app(cfg, oauth_client=FakeGoogleOAuth(), folder_verifier=lambda *args: pytest.fail("must not verify")),
        base_url="http://127.0.0.1:8765",
    )
    client.get("/", params={"code": "oauth-code", "state": "oauth-state"})
    settings = client.get("/picker-config").json()
    wrong_folder = client.post(
        "/complete",
        json={"folder_id": "different-folder"},
        headers={"Origin": "http://127.0.0.1:8765", "X-Studio-CSRF": settings["csrf"]},
    )
    no_csrf = client.post(
        "/complete", json={"folder_id": FOLDER}, headers={"Origin": "http://127.0.0.1:8765"}
    )
    assert wrong_folder.status_code == 400
    assert no_csrf.status_code == 403
    assert not cfg.output_path.exists()


def test_setup_config_requires_mode_0600_and_output_outside_repository(tmp_path):
    cfg_path = tmp_path / "setup.json"
    cfg_path.write_text(json.dumps({
        "installed": {"client_id": "x.apps.googleusercontent.com", "client_secret": "secret"},
        "picker_api_key": "api-key",
        "project_number": "1234567890",
        "owner_email": OWNER,
        "expected_folder_id": FOLDER,
    }))
    os.chmod(cfg_path, 0o644)
    with pytest.raises(SetupError, match="mode 0600"):
        load_config(cfg_path)
    os.chmod(cfg_path, 0o600)
    repo_path = Path(__file__).resolve().parents[1] / "drive-secret.json"
    with pytest.raises(SetupError, match="outside the repository"):
        load_config(cfg_path, output_path=repo_path)


def test_drive_folder_verification_rejects_public_permission():
    def handle(request):
        assert request.headers["Authorization"] == "Bearer short-lived-access-token"
        if request.url.path == f"/drive/v3/files/{FOLDER}":
            return httpx.Response(200, json={
                "id": FOLDER,
                "name": "Deliverables",
                "mimeType": "application/vnd.google-apps.folder",
                "owners": [{"emailAddress": OWNER}],
                "capabilities": {"canAddChildren": True},
                "trashed": False,
            })
        if request.url.path == f"/drive/v3/files/{FOLDER}/permissions":
            return httpx.Response(200, json={"permissions": [{"type": "anyone", "role": "reader"}]})
        raise AssertionError(request.url)

    with pytest.raises(SetupError, match="broad sharing"):
        verify_selected_folder(
            "short-lived-access-token", FOLDER, OWNER, transport=httpx.MockTransport(handle)
        )
