# AI Film n Motion Studio — operations and validation

Last verified: 2026-12-14 (Asia/Jakarta). This status combines live endpoint checks, connected service reads, and local tests. Source changes in commit `f38591162f9273d9571eb28c7cfa67b0bc82d466` have not been deployed.

## Verified architecture

- Pipeline MCP endpoint: `https://pipeline.kizelabs.biz.id/mcp`.
- OAuth issuer: `https://auth.kizelabs.biz.id/oidc`; resource audience is `https://pipeline.kizelabs.biz.id/mcp`; required MCP scope is `studio.transfer`.
- The live transfer service is reachable at the Pipeline domain over HTTPS. Health and protected-resource metadata are separate from authenticated transfer tools.
- Dokploy exposes the `AI Film Studio Pipeline` project as Compose services, not an Application. The project contains `Kizelabs Dokploy MCP` and `Transfer Gateway`. The Dokploy API record says `Transfer Gateway` is idle with no deployment history, but read-only SSH inspection confirmed a healthy live container named `ai-film-studio-pipeline-transfer-gateway-5hx7fg-gateway-1`. It uses image `studio-transfer-gateway:oauth-team` (image ID `7be21313fa9e`), routes `pipeline.kizelabs.biz.id` through Traefik's `websecure`/`letsencrypt`, and bind-mounts `/var/lib/studio-transfer-gateway/data` at `/data`. The Dokploy Compose file currently resolves to the older image tag `studio-transfer-gateway:7dfbf77`; redeploying that stale record could roll back the live gateway.
- The new source image was built on the VPS as `studio-transfer-gateway:hardening-f385911` (image ID `fb085d5b7d64733195aaae586d29149546096d325b2348929d9dc90699572b86`) and smoke-tested in an isolated container. The existing `oauth-team` tag was restored to the original `7be21313fa9e` image. The production container and `/data` volume were not restarted or changed. A root-only environment file and pre-change image, Compose, SQLite, and object-store backups are present on the VPS; no secret values were included in diagnostics.
- Dokploy OAuth permissions were inspected: all four available connections grant only `dokploy.read`. A Compose update attempt was rejected by the Dokploy MCP gateway with `This gateway permits approved read-only tools for authorized Dokploy projects only.` No deployment occurred.
- Google Drive is connected as the owner account. The existing `Deliverables/EDGE-TTS-TEST-001` subfolder contains the original audition outputs. Google Drive's stored SHA-256 checksums match the QA report for the MP3, WAV, SRT and ZIP. Each of those files, plus `qa.json`, has individual reader permissions for the owner and the three authorized viewer accounts; the parent folders remain private. The files were downloaded through Google Drive's file-reference flow without bringing binary content into model context.

## Upload procedure

Run `scripts/colab_push.py` in the same Colab kernel that holds the rendered file. The kernel generates a random secret and retains it in memory:

```python
path = "/content/studio-voice-character-001/gadis-character-comparison.mp4"
intent = prepare_upload(path, "VOICE-CHARACTER-001")
```

Pass `intent` to the authenticated Pipeline `issue_upload` MCP tool. It contains the job, filename, exact size, SHA-256, and only the secret's SHA-256 commitment. Pass the returned structured result to `push(path, ticket)` in the same kernel. Do not print or copy a raw upload secret. The uploader accepts only the configured Pipeline HTTPS origin, rejects redirects, uses normal TLS verification, sends exact `Content-Length`, and verifies the response size and SHA-256.

For a lost response, prepare a fresh secret and issue the same manifest again. The gateway reuses the matching artifact ID and rotates the pending ticket commitment. If the matching object is already present and verified, the gateway returns `status=ready` without starting another upload. An incomplete or mismatched object is preserved for review.

After upload, use `get_artifact` to confirm status, size and SHA-256. Use `get_download_link` for a short-lived private URL; verify a complete download and a `Range` response before sharing it. The signed URL is a temporary capability. It is not itself proof that ChatGPT will create a native media attachment.

## One-time Google Drive owner consent

The publisher is conditional on valid server-side configuration:

```dotenv
STUDIO_DRIVE_FOLDER=<existing private Deliverables folder ID>
STUDIO_DRIVE_READERS=<approved reader accounts>
STUDIO_DRIVE_CREDENTIALS=/run/secrets/studio-drive-oauth.json
```

`scripts/drive_picker_setup.py` is the implemented one-time owner-side Picker flow. Run it on the owner's computer, not on the VPS. It listens only on `127.0.0.1`, uses an installed-app OAuth client with authorization code + PKCE S256, requests `drive.file` and offline consent, and opens Picker so the owner explicitly selects the existing folder. The helper verifies the exact configured folder ID, owner, write capability, and absence of broad sharing. It writes only `client_id`, `client_secret`, and `refresh_token` to a new mode-0600 JSON file in a mode-0700 directory outside the repository. OAuth codes are removed from the browser URL by redirect; local HTTP access logging is disabled. The browser receives only the short-lived access token needed by Picker and the restricted API key; refresh credentials never enter page content, session cookies, logs, Git, or ChatGPT.

Owner setup:

1. In the same Google Cloud project, enable the Google Drive API and Google Picker API. Create a **Desktop app** OAuth client, configure its consent screen with the authorized owner account, and create a browser API key restricted to the loopback origin `http://127.0.0.1:8765/*` and Google's Picker origin `https://docs.google.com/*`; restrict that key to the Picker and Drive APIs. Use that project's numeric project number for Picker's App ID.
2. On the owner's computer, install the pinned helper dependencies in a private virtual environment and create the private config directory:

   ```bash
   python3 -m venv ~/.venvs/studio-drive-setup
   ~/.venvs/studio-drive-setup/bin/pip install -r requirements-drive-setup.txt
   install -d -m 700 ~/.config/studio-transfer-gateway
   cp scripts/drive-picker-config.example.json ~/.config/studio-transfer-gateway/drive-picker-config.json
   chmod 600 ~/.config/studio-transfer-gateway/drive-picker-config.json
   ```

   Replace every placeholder locally, set the exact existing Deliverables folder ID, and keep the file out of Git. Never send its contents through ChatGPT.
3. Run `~/.venvs/studio-drive-setup/bin/python scripts/drive_picker_setup.py --config ~/.config/studio-transfer-gateway/drive-picker-config.json`. Complete Google Sign-In as the authorized folder owner and select the exact configured Deliverables folder. On success, the helper creates `~/.config/studio-transfer-gateway/studio-drive-oauth.json` and exits. It refuses to overwrite existing credentials.
4. In Dokploy, add that generated JSON as a server-side secret and mount it read-only at `/run/secrets/studio-drive-oauth.json`. Set `STUDIO_DRIVE_CREDENTIALS` to that path, `STUDIO_DRIVE_FOLDER` to the same folder ID, and `STUDIO_DRIVE_READERS` to the approved reader accounts. Keep the folder private and preserve its existing contents.
5. After an authorized deployment, verify `publish_drive` appears in authenticated MCP discovery. Publish a known artifact, then check its byte count, checksum, and individual reader permissions. Do not claim live publishing until that test succeeds.

The helper dependency pins are in `requirements-drive-setup.txt`; `requirements-dev.txt` includes them for local testing. Google documents the [installed-app OAuth flow](https://developers.google.com/identity/protocols/oauth2/native-app), [Picker setup](https://developers.google.com/picker/guides/overview), [Drive API scopes](https://developers.google.com/workspace/drive/api/guides/api-specific-auth), [uploading into a folder](https://developers.google.com/workspace/drive/api/guides/folder), and [refresh-token expiration](https://developers.google.com/identity/protocols/oauth2#expiration). An external consent screen left in Testing causes Drive refresh tokens to expire after seven days; follow Google's consent-screen publishing and verification requirements before relying on a long-lived grant.

`publish_drive` appears in MCP discovery only when the publisher has both credentials and a destination. After publishing, verify the Drive file size/checksum and each approved reader permission. Keep the existing `Deliverables` folder and all previous contents.

## Live validation snapshot

| Check | Observed result |
|---|---|
| DNS and origin | Pipeline resolves to `168.110.214.200`. |
| TLS | OpenSSL received three certificates and returned `Verification: OK` / `Verify return code: 0 (ok)` for `pipeline.kizelabs.biz.id`; issuer is Let's Encrypt YR1. Python HTTPS requests also succeeded with the system trust store. |
| `GET /healthz` | HTTP 200. |
| `GET /.well-known/oauth-protected-resource/mcp` | HTTP 200; issuer and `studio.transfer` scope match the configured resource. |
| OIDC discovery | HTTP 200 over verified TLS; issuer, authorization, token and JWKS endpoints are present; PKCE `S256` and `refresh_token` are advertised. An actual refresh-token exchange was not observed. |
| MCP initialization and `tools/list` | `initialize` returned HTTP 200 and protocol `2025-03-26`. Live `tools/list` returns `issue_upload`, `get_artifact`, `list_artifacts`, and `get_download_link`; `publish_drive` and the new upload commitment/reconciliation fields are absent. |
| Unauthenticated MCP tool call | Rejected with `Authentication required` and a protected-resource challenge. The Streamable HTTP response uses HTTP 200 with an MCP `isError` result. |
| Authenticated Pipeline tool call | `list_artifacts` succeeded after the Pipeline connection was reauthenticated. |
| Dokploy discovery and write boundary | Application search returned zero results. Project data identifies `Transfer Gateway`. Read-only SSH inspection confirmed the live container, health, TLS route, image ID and persistent data bind. The stored Compose record is stale (`idle`, zero deployment records, older image tag, no tracked mounts). Every Dokploy connection has only `dokploy.read`; `compose.update` was rejected by the read-only gateway policy. |
| Drive access | The connected owner can access the private Deliverables folder and existing Edge TTS outputs. The five output/QA files have individual reader permissions for the approved owner/viewer accounts. The parent folders remain owner-only; no broader folder sharing was added. |
| Local tests | `21 passed` with isolated test-only Dokploy IDs and credentials in a temporary virtual environment; one AnyIO deprecation warning was reported. The new local Picker helper tests use mocked Google responses; they do not constitute live owner consent. |

## Pending `VOICE-CHARACTER-001` records

The live Pipeline API returned two pending rows for the same `gadis-character-comparison.mp4` manifest:

| Size | SHA-256 | Created (UTC) | Drive state |
|---:|---|---|---|
| 514,627 bytes | `b396d90fee15c2b8e2afb737ba332733a330daff5d5d7f8063a73d4bcb1af054` | 2026-12-13 10:27:48 | no Drive file |
| 514,627 bytes | `b396d90fee15c2b8e2afb737ba332733a330daff5d5d7f8063a73d4bcb1af054` | 2026-12-13 10:27:37 | no Drive file |

The live API does not return `expires_at`; the records are older than the gateway's 30-minute default upload TTL, but the stale status is still stored as `pending`. A Drive search for the exact MP4 filename returned no result. The updated local gateway reports such tickets as expired and adds `reconcile_expired_uploads(job)`. That operation marks only expired rows with no final or partial file as expired, promotes a final object only after exact size/SHA verification, and leaves partial or mismatched files untouched for review. It deletes no files. The tool is not yet deployed, so the two production rows have not been reconciled.

## Colab audition and recovered assets

`list_runtimes` currently returns no runtimes. Both `runtimes/studio-voice-character-001` and the original `runtimes/studio-edge-tts-cpu-001` return not found. An eligible Free-tier standard CPU runtime `runtimes/studio-e2e-acceptance-cpu-001` was created earlier; C++20 compile/run, FFmpeg 6.1.1, H.264/AAC encoders, and Pipeline health passed. Its session was closed and the runtime has since expired. No runtime is being kept alive. The original outputs were recovered from the existing private Drive subfolder `EDGE-TTS-TEST-001`, which is inside `Deliverables`.

| File | Size | Drive SHA-256 |
|---|---:|---|
| MP3 | 61,056 bytes | `5aeb2e387c5611d7169af5588f6b652f810552a67eae7d29c5f92e0b1ef33d0a` |
| WAV | 1,465,446 bytes | `6d5c2f0ef055ec156f86aa73bcbb94fd2e29aee024541bfdf2f14ffded3369c2` |
| SRT | 170 bytes | `3cbed54d8f4d16d572e9eb5d828042c152213e86b807b2ab078f2545878e0b78` |
| QA JSON | 1,923 bytes | `091be558cc837de4956f4f2790cdb79f217309879b8abe7a72ddfd3a862dc7b3` |
| ZIP | 1,176,109 bytes | `2aae93351ccd377a368f451b3c8c4b651887d3619b117323d77e70b65fedbe7c` |

The private Drive file URLs are kept out of this public repository and are returned only in the authenticated completion report.

Google Drive metadata and file-reference downloads succeeded. The Drive SHA-256 values match the QA summary's MP3/WAV/SRT/ZIP hashes. The recovered files are available directly in Drive; no new Pipeline artifact upload or playback test is claimed.

## Acceptance results and blockers

- Pipeline health, TLS, OAuth resource metadata, OIDC discovery, and authenticated `list_artifacts` passed.
- Local upload tests cover exact length, SHA-256, retry/idempotency, single-use authorization, HTTP range responses, and Drive publisher mocks. These do not prove the live transfer or live Drive integration.
- The live MCP tool list lacks `publish_drive`. The Dokploy Transfer Gateway record has no Drive settings or secret mount and reports `idle` with no deployments; the live endpoint is nevertheless healthy. Do not overwrite or redeploy this record until its running service and persistent storage are identified.
- The original runtime is unavailable. A new Free-tier CPU runtime passed compile/FFmpeg/health smoke checks, but no new media has yet been transferred through the Pipeline gateway. Existing Drive metadata/reference downloads verify the archived source files, not the gateway transfer path.
- Pipeline calls work after reauthentication. ColabGPU is connected and reports the Free tier, but no runtime is currently available. The earlier isolated acceptance runtime passed its smoke checks and has expired.
- The live gateway has no `STUDIO_DRIVE_*` settings or credential mount, and live MCP discovery lacks `publish_drive`. The Drive copies and viewer permissions already exist, but the gateway's server-side publisher remains unconfigured. The connected Drive app's delegated token cannot be copied into the gateway. The owner must configure the local helper and complete Google consent, then install the generated JSON through Dokploy's server-side read-only secret mount.
- The live MCP tool schema does not accept the upload-secret commitment implemented in the local source. Authenticated binary transfer and safe reconciliation therefore remain unverified until the approved new gateway is deployed and ChatGPT refreshes the tool schema.
- The current Dokploy connection cannot update Compose or deploy. Before attempting a release, obtain an explicitly scoped write-enabled Dokploy authorization for this project and its `Transfer Gateway` Compose service. Do not substitute direct Docker deployment for that required authorization.
- The earlier approved Dokploy API-key cleanup remains unverified: the Dokploy web dashboard previously failed to load, and no API-key inventory is available through the current read-only MCP connection.

## Rollback

The live service remains on its original image and persistent bind `/var/lib/studio-transfer-gateway/data:/data`; there is no production release to roll back. The old image is retained as `studio-transfer-gateway:rollback-f385911` and is also tagged `studio-transfer-gateway:oauth-team`. The new image is retained separately as `studio-transfer-gateway:hardening-f385911`. If the old tag ever needs to be restored, the exact alias command is:

```bash
sudo docker tag studio-transfer-gateway:rollback-f385911 studio-transfer-gateway:oauth-team
```

This command only restores a local Docker tag; it does not restart a container. Any future redeploy must use an updated, verified Dokploy Compose record through a write-authorized Dokploy connection. Preserve `/var/lib/studio-transfer-gateway/data` and the current container while reconciling the stale record. The pre-change SQLite database, object store, Compose definition, and image are backed up under `/var/lib/studio-transfer-gateway/backups` (SQLite backup is adjacent to the active database). No Drive files or permissions were changed during validation.
