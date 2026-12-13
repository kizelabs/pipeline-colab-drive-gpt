#!/usr/bin/env python3
"""Create a private Google Drive refresh-token file through a loopback Picker flow.

This utility runs only on the owner's computer. It never sends OAuth credentials
to ChatGPT or to the public Pipeline gateway.
"""

from __future__ import annotations

import argparse
import asyncio
import html
import json
import os
import re
import secrets
import stat
import tempfile
import time
import webbrowser
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

import httpx
import uvicorn
from authlib.integrations.starlette_client import OAuth
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from starlette.background import BackgroundTask
from starlette.middleware.sessions import SessionMiddleware


OWNER_EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
FOLDER_ID_RE = re.compile(r"^[A-Za-z0-9_-]{3,300}$")
GOOGLE_DRIVE_FILE_SCOPE = "https://www.googleapis.com/auth/drive.file"
GOOGLE_OAUTH_METADATA = "https://accounts.google.com/.well-known/openid-configuration"
DRIVE_API = "https://www.googleapis.com/drive/v3"
PICKER_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Authorize Studio Drive publisher</title>
  <style nonce="__NONCE__">
    body { font: 16px system-ui, sans-serif; max-width: 46rem; margin: 4rem auto; padding: 0 1rem; }
    button { font: inherit; padding: .7rem 1rem; }
    #status { margin-top: 1rem; white-space: pre-wrap; }
  </style>
</head>
<body>
  <h1>Select the authorized Deliverables folder</h1>
  <p>Choose the exact private folder configured for the Pipeline publisher.
     The local utility verifies its ID, owner, write capability, and permissions.</p>
  <button id="pick" type="button" disabled>Loading Google Picker…</button>
  <p id="status" role="status">Waiting for the Picker API.</p>
  <script nonce="__NONCE__" src="https://apis.google.com/js/api.js"></script>
  <script nonce="__NONCE__">
  (() => {
    const button = document.getElementById('pick');
    const status = document.getElementById('status');
    let settings;
    const setStatus = (message) => { status.textContent = message; };
    async function loadSettings() {
      const response = await fetch('/picker-config', {cache: 'no-store'});
      if (!response.ok) throw new Error('The local authorization session expired.');
      settings = await response.json();
      button.disabled = false;
      button.textContent = 'Choose Deliverables folder';
    }
    function showPicker() {
      const view = new google.picker.DocsView(google.picker.ViewId.FOLDERS)
        .setIncludeFolders(true)
        .setSelectFolderEnabled(true);
      const picker = new google.picker.PickerBuilder()
        .addView(view)
        .setOAuthToken(settings.access_token)
        .setDeveloperKey(settings.api_key)
        .setAppId(settings.project_number)
        .setMaxItems(1)
        .setOrigin(location.origin)
        .setCallback(async (data) => {
          if (data.action === google.picker.Action.CANCEL) {
            setStatus('Selection cancelled. You may choose the folder again.');
            return;
          }
          if (data.action !== google.picker.Action.PICKED) return;
          const item = (data.docs || [])[0];
          if (!item || item.id !== settings.expected_folder_id) {
            setStatus('That is not the configured Deliverables folder. Select the expected folder.');
            return;
          }
          button.disabled = true;
          setStatus('Verifying folder ownership and permissions…');
          try {
            const response = await fetch('/complete', {
              method: 'POST',
              cache: 'no-store',
              headers: {'Content-Type': 'application/json', 'X-Studio-CSRF': settings.csrf},
              body: JSON.stringify({folder_id: item.id})
            });
            const result = await response.json();
            if (!response.ok) throw new Error(result.detail || 'Folder verification failed.');
            setStatus('Credentials were saved to a private local file. Add that file to Dokploy as a read-only secret mount.');
          } catch (error) {
            button.disabled = false;
            setStatus(error.message || 'Folder verification failed.');
          }
        }).build();
      picker.setVisible(true);
    }
    button.addEventListener('click', showPicker);
    window.addEventListener('load', () => {
      gapi.load('picker', {callback: () => loadSettings().catch((e) => setStatus(e.message))});
    });
  })();
  </script>
</body>
</html>
"""


class SetupError(ValueError):
    """A safe-to-display setup validation error."""


@dataclass(frozen=True)
class SetupConfig:
    client_id: str
    client_secret: str
    picker_api_key: str
    project_number: str
    owner_email: str
    expected_folder_id: str
    output_path: Path
    port: int = 8765


def _private_mode(path: Path, description: str) -> None:
    if os.name == "posix" and stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise SetupError(f"{description} must have mode 0600")


def load_config(config_path: Path, output_path: Path | None = None, port: int = 8765) -> SetupConfig:
    config_path = config_path.expanduser()
    if config_path.is_symlink() or not config_path.is_file():
        raise SetupError("Setup config must be a regular private JSON file")
    _private_mode(config_path, "Setup config")
    try:
        raw = json.loads(config_path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise SetupError("Setup config is not valid JSON") from exc
    if not isinstance(raw, dict) or set(raw) != {
        "installed", "picker_api_key", "project_number", "owner_email", "expected_folder_id"
    }:
        raise SetupError("Setup config must contain the documented Google OAuth and Picker fields")
    client = raw.get("installed")
    if not isinstance(client, dict):
        raise SetupError("Setup config must contain an installed-app OAuth client")
    client_id = client.get("client_id")
    client_secret = client.get("client_secret")
    api_key = raw.get("picker_api_key")
    project_number = raw.get("project_number")
    owner_email = raw.get("owner_email")
    folder_id = raw.get("expected_folder_id")
    if not isinstance(client_id, str) or not client_id.endswith(".apps.googleusercontent.com"):
        raise SetupError("Setup config has an invalid Google OAuth client ID")
    if not isinstance(client_secret, str) or not client_secret:
        raise SetupError("Setup config has no OAuth client secret")
    if not isinstance(api_key, str) or not api_key or any(c.isspace() for c in api_key):
        raise SetupError("Setup config has an invalid Picker API key")
    if not isinstance(project_number, str) or not project_number.isdigit():
        raise SetupError("Setup config has an invalid Google Cloud project number")
    if not isinstance(owner_email, str) or not OWNER_EMAIL_RE.fullmatch(owner_email):
        raise SetupError("Setup config has an invalid owner email")
    if not isinstance(folder_id, str) or not FOLDER_ID_RE.fullmatch(folder_id):
        raise SetupError("Setup config has an invalid expected folder ID")
    if not 1024 <= port <= 65535:
        raise SetupError("Loopback port is outside the supported range")

    if output_path is None:
        output_path = Path.home() / ".config" / "studio-transfer-gateway" / "studio-drive-oauth.json"
    output_path = output_path.expanduser().resolve(strict=False)
    repository = Path(__file__).resolve().parents[1]
    if output_path == repository or repository in output_path.parents:
        raise SetupError("Credential output must be outside the repository")
    if output_path.exists() or output_path.is_symlink():
        raise SetupError("Credential output already exists; choose a new path or review it before removal")
    return SetupConfig(
        client_id=client_id,
        client_secret=client_secret,
        picker_api_key=api_key,
        project_number=project_number,
        owner_email=owner_email.lower(),
        expected_folder_id=folder_id,
        output_path=output_path,
        port=port,
    )


def _ensure_private_output_dir(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name == "posix" and stat.S_IMODE(path.parent.stat().st_mode) & 0o077:
        raise SetupError("Credential output directory must have mode 0700")
    if path.exists() or path.is_symlink():
        raise SetupError("Credential output already exists; it will not be overwritten")


def write_credentials(path: Path, credentials: dict[str, str]) -> None:
    """Create a mode-0600 credential file without replacing an existing path."""
    _ensure_private_output_dir(path)
    fd, temp_name = tempfile.mkstemp(prefix=".studio-drive-", dir=path.parent)
    temp_path = Path(temp_name)
    try:
        if os.name == "posix":
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(credentials, stream, separators=(",", ":"))
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        # A hard link is atomic and fails if another process created the target.
        os.link(temp_path, path, follow_symlinks=False)
        if os.name == "posix":
            os.chmod(path, 0o600, follow_symlinks=False)
        temp_path.unlink()
        if os.name == "posix":
            dir_fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
    except BaseException:
        temp_path.unlink(missing_ok=True)
        raise


def verify_selected_folder(
    access_token: str,
    folder_id: str,
    owner_email: str,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, str]:
    """Check the selected Drive folder is the expected private writable owner folder."""
    headers = {"Authorization": f"Bearer {access_token}"}
    with httpx.Client(timeout=httpx.Timeout(15, connect=5), trust_env=False,
                      follow_redirects=False, transport=transport) as client:
        response = client.get(
            f"{DRIVE_API}/files/{folder_id}",
            params={"fields": "id,name,mimeType,owners(emailAddress),capabilities(canAddChildren),trashed",
                    "supportsAllDrives": "true"},
            headers=headers,
        )
        response.raise_for_status()
        folder = response.json()
        owners = folder.get("owners") or []
        owner_ok = any(
            isinstance(item, dict) and str(item.get("emailAddress", "")).lower() == owner_email.lower()
            for item in owners
        )
        if (folder.get("id") != folder_id
                or folder.get("mimeType") != "application/vnd.google-apps.folder"
                or folder.get("trashed")
                or not folder.get("capabilities", {}).get("canAddChildren")
                or not owner_ok):
            raise SetupError("Selected folder is not the configured writable folder owned by the authorized account")

        page_token = None
        while True:
            params: dict[str, Any] = {
                "fields": "nextPageToken,permissions(type,deleted)",
                "supportsAllDrives": "true",
                "pageSize": 100,
            }
            if page_token:
                params["pageToken"] = page_token
            response = client.get(
                f"{DRIVE_API}/files/{folder_id}/permissions", params=params, headers=headers
            )
            response.raise_for_status()
            data = response.json()
            if any(
                item.get("type") in ("anyone", "domain", "group") and not item.get("deleted")
                for item in data.get("permissions", [])
            ):
                raise SetupError("Selected folder has broad sharing; keep it private before enabling publishing")
            page_token = data.get("nextPageToken")
            if not page_token:
                break
    return {"id": folder_id, "name": str(folder.get("name", ""))}


def _new_google_client(config: SetupConfig):
    oauth = OAuth()
    oauth.register(
        name="google",
        client_id=config.client_id,
        client_secret=config.client_secret,
        server_metadata_url=GOOGLE_OAUTH_METADATA,
        client_kwargs={
            "scope": f"openid email {GOOGLE_DRIVE_FILE_SCOPE}",
            "code_challenge_method": "S256",
        },
    )
    return oauth.google


def create_app(
    config: SetupConfig,
    oauth_client: Any | None = None,
    folder_verifier: Callable[[str, str, str], dict[str, str]] | None = None,
    credential_writer: Callable[[Path, dict[str, str]], None] = write_credentials,
) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.config = config
    app.state.google = oauth_client or _new_google_client(config)
    app.state.folder_verifier = folder_verifier or verify_selected_folder
    app.state.credential_writer = credential_writer
    app.state.grants: dict[str, dict[str, Any]] = {}
    app.state.shutdown_event = asyncio.Event()
    app.add_middleware(
        SessionMiddleware,
        secret_key=secrets.token_urlsafe(32),
        session_cookie="studio_drive_picker",
        max_age=600,
        same_site="lax",
        https_only=False,  # The helper binds only to the machine's loopback interface.
    )

    expected_host = f"127.0.0.1:{config.port}"
    expected_origin = f"http://{expected_host}"

    @app.middleware("http")
    async def loopback_guard(request: Request, call_next):
        if request.headers.get("host", "").lower() != expected_host:
            return JSONResponse({"detail": "Local setup host rejected"}, status_code=403)
        origin = request.headers.get("origin")
        if origin and origin != expected_origin:
            return JSONResponse({"detail": "Local setup origin rejected"}, status_code=403)
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        return response

    def get_grant(request: Request) -> tuple[str, dict[str, Any]]:
        session_id = request.session.get("drive_setup_id")
        grant = app.state.grants.get(session_id) if isinstance(session_id, str) else None
        if not grant or grant["expires_at"] < time.time():
            request.session.clear()
            raise SetupError("The local authorization session expired; restart the utility")
        return session_id, grant

    @app.get("/start")
    async def start(request: Request):
        if config.output_path.exists():
            return JSONResponse({"detail": "Credentials already exist; setup is disabled"}, status_code=409)
        redirect_uri = f"http://127.0.0.1:{config.port}"
        try:
            return await app.state.google.authorize_redirect(
                request,
                redirect_uri,
                access_type="offline",
                prompt="consent",
                login_hint=config.owner_email,
            )
        except Exception:
            return JSONResponse({"detail": "Could not start Google authorization"}, status_code=502)

    @app.get("/")
    async def callback(request: Request):
        if "error" in request.query_params:
            return HTMLResponse("<h1>Google authorization was not completed.</h1>", status_code=400)
        if not request.query_params.get("code"):
            return HTMLResponse("<p>Start the one-time owner authorization at <a href='/start'>/start</a>.</p>")
        try:
            token = await app.state.google.authorize_access_token(request)
        except Exception:
            request.session.clear()
            return HTMLResponse("<h1>Google authorization failed. The code was not saved.</h1>", status_code=400)
        user = token.get("userinfo") or {}
        scopes = token.get("scope")
        granted_scopes = set(scopes.split()) if isinstance(scopes, str) else set(scopes or [])
        if (user.get("email_verified") is not True
                or str(user.get("email", "")).lower() != config.owner_email
                or (granted_scopes and GOOGLE_DRIVE_FILE_SCOPE not in granted_scopes)
                or not token.get("access_token")
                or not token.get("refresh_token")):
            request.session.clear()
            return HTMLResponse("<h1>Owner, Drive scope, or offline consent did not match. No credentials were saved.</h1>", status_code=403)
        session_id = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        app.state.grants[session_id] = {
            "access_token": token["access_token"],
            "refresh_token": token["refresh_token"],
            "expires_at": time.time() + 600,
        }
        request.session.clear()
        request.session["drive_setup_id"] = session_id
        request.session["drive_setup_csrf"] = csrf
        return RedirectResponse("/picker", status_code=303)

    @app.get("/picker", response_class=HTMLResponse)
    async def picker(request: Request):
        try:
            get_grant(request)
        except SetupError as exc:
            return HTMLResponse(f"<h1>{html.escape(str(exc))}</h1>", status_code=401)
        nonce = secrets.token_urlsafe(18)
        page = PICKER_HTML.replace("__NONCE__", nonce)
        return HTMLResponse(
            page,
            headers={
                "Content-Security-Policy": (
                    f"default-src 'none'; script-src 'self' 'nonce-{nonce}' https://apis.google.com https://www.gstatic.com; "
                    f"style-src 'self' 'nonce-{nonce}'; frame-src https://docs.google.com https://drive.google.com; "
                    "connect-src 'self' https://www.googleapis.com https://apis.google.com https://accounts.google.com; "
                    "img-src 'self' data: https://*.googleusercontent.com; "
                    "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
                )
            },
        )

    @app.get("/picker-config")
    async def picker_config(request: Request):
        try:
            _, grant = get_grant(request)
        except SetupError as exc:
            return JSONResponse({"detail": str(exc)}, status_code=401)
        return {
            "access_token": grant["access_token"],
            "api_key": config.picker_api_key,
            "project_number": config.project_number,
            "expected_folder_id": config.expected_folder_id,
            "csrf": request.session["drive_setup_csrf"],
        }

    @app.post("/complete")
    async def complete(request: Request):
        try:
            session_id, grant = get_grant(request)
        except SetupError as exc:
            return JSONResponse({"detail": str(exc)}, status_code=401)
        if not secrets.compare_digest(
            str(request.headers.get("x-studio-csrf", "")),
            str(request.session.get("drive_setup_csrf", "")),
        ):
            return JSONResponse({"detail": "Local setup request rejected"}, status_code=403)
        try:
            payload = await request.json()
        except Exception:
            return JSONResponse({"detail": "Invalid folder selection"}, status_code=400)
        if not isinstance(payload, dict) or set(payload) != {"folder_id"}:
            return JSONResponse({"detail": "Invalid folder selection"}, status_code=400)
        if payload.get("folder_id") != config.expected_folder_id:
            return JSONResponse({"detail": "Selected folder does not match the configured Deliverables folder"}, status_code=400)
        try:
            await asyncio.to_thread(
                app.state.folder_verifier,
                grant["access_token"],
                config.expected_folder_id,
                config.owner_email,
            )
            app.state.credential_writer(
                config.output_path,
                {
                    "client_id": config.client_id,
                    "client_secret": config.client_secret,
                    "refresh_token": grant["refresh_token"],
                },
            )
        except Exception:
            return JSONResponse({"detail": "Drive folder verification or private credential save failed"}, status_code=403)
        finally:
            # Remove the in-memory access and refresh tokens after this one selection attempt.
            app.state.grants.pop(session_id, None)
            request.session.clear()
        return JSONResponse(
            {"status": "credentials_created"},
            background=BackgroundTask(app.state.shutdown_event.set),
        )

    return app


def run_local(config: SetupConfig) -> None:
    app = create_app(config)
    url = f"http://127.0.0.1:{config.port}/start"

    async def serve() -> None:
        server = uvicorn.Server(
            uvicorn.Config(app, host="127.0.0.1", port=config.port, access_log=False, log_level="error")
        )
        task = asyncio.create_task(server.serve())
        while not server.started and not task.done():
            await asyncio.sleep(0.05)
        if task.done():
            await task
            return
        print(f"Local Google authorization is ready at {url}")
        print("Browser access tokens stay local; authorization codes are not logged.")
        webbrowser.open(url)
        await app.state.shutdown_event.wait()
        server.should_exit = True
        await task
        print(f"Private credential file created: {config.output_path}")
        print("Add it to Dokploy as a read-only secret mount. Do not upload it to Git or ChatGPT.")

    try:
        asyncio.run(serve())
    except KeyboardInterrupt:
        print("Local Drive setup cancelled; no credential file was created.")
    except OSError:
        raise SetupError("Could not bind the loopback listener; close any service using port 8765") from None


def main() -> int:
    parser = argparse.ArgumentParser(description="Authorize the existing Drive folder for the Pipeline publisher")
    parser.add_argument("--config", type=Path, required=True, help="Private Picker/OAuth JSON config (mode 0600)")
    parser.add_argument("--output", type=Path, help="Credential output path outside the repository")
    parser.add_argument("--port", type=int, default=8765, help="Loopback listener port (default: 8765)")
    args = parser.parse_args()
    try:
        config = load_config(args.config, args.output, args.port)
        _ensure_private_output_dir(config.output_path)
        run_local(config)
    except SetupError as exc:
        print(f"Drive setup stopped: {exc}")
        return 2
    except Exception:
        # Never print exception text here: OAuth libraries may include request details.
        print("Drive setup stopped safely. No credential values were printed.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
