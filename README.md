# AI Film n Motion Studio — Transfer Gateway v1.0

A single-owner, authenticated binary transfer relay for Colab render and audio artifacts. The transfer service uses Python. Renderers can use their existing languages and toolchains.

## Why a push relay?

The relay accepts bounded, one-artifact uploads from Colab. Colab generates a random upload secret in its kernel and sends only the secret's SHA-256 commitment to MCP; the raw secret stays in Colab memory and is stored only as a hash on the server. Drive credentials stay on the server, and binary data stays out of model context. The HTTPS relay must be reachable from both Colab and the MCP client.

```
ChatGPT / Codex                       user-owned VPS
  |-- MCP: issue_upload (manifest + -> authenticated relay
  |   secret commitment)              |         |
  |<- artifact ID, fixed URL, expiry -|         |
  |-- Colab execute_code + ticket --> Colab     |
                                       |-- HTTPS PUT (raw bytes) --> relay
  |-- MCP: get_artifact -------------> checksum-verified object
  |-- MCP: get_download_link --------> signed playback/download URL
  |-- MCP: publish_drive (optional) -> private Drive copy + verified viewers
```

The URL can be opened and played by a browser without requesting an access grant while the signed capability is valid. Treat it as private: anyone possessing it can use it during its lifetime. **A URL is not a native ChatGPT attachment.** Whether ChatGPT can materialize media returned by a new MCP server must be verified with the actual installed plugin. Durable Google Drive links are the fallback and preferred studio archive.

## What's included

- `studio_gateway/app.py`: bounded raw HTTP uploads, SHA-256 and length verification, single-use capability claims, idempotent upload reservations, SQLite metadata, atomic finalization, signed downloads with HTTP Range support, single-owner JWT access control, minimal stateless MCP JSON-RPC transport.
- `studio_gateway/drive.py`: optional owner-authorized Drive API publishing; pre-generated file ID for retries, resumable session/chunk upload, exact checksum verification, private destination checks, verified account grants. Tests use a mocked Drive API, not live credentials.
- `scripts/colab_push.py`: stdlib-only manifest, kernel-local secret generation and streaming uploader. It pins uploads to the Pipeline HTTPS host, verifies TLS by default and refuses redirects. No GPU is required for audio transfer.
- `tests/`: 14 local tests, including idempotent tickets, stale-ticket reconciliation, untrusted-host rejection, and a loopback HTTP transfer with a generated video fixture.
- `Dockerfile`, `compose.production.yaml`, `Caddyfile.example`, `.env.example`: deployment templates; production Compose preserves the existing `/data` bind and external Traefik network; no credentials.
- `STUDIO_INTEGRATION.md`: studio operating protocol.

## Local development

Python 3.13 tested. From the project root:

```sh
python -m venv .venv
. .venv/bin/activate
pip install -r requirements-dev.txt
PYTHONPATH=. pytest -q
```

Generate two separate secrets locally, never in chat:

```sh
python -c 'import secrets; print(secrets.token_urlsafe(48))'
python -c 'import secrets; print(secrets.token_urlsafe(48))'
```

Copy `.env.example` to `.env`, replace both placeholder keys, then protect and load the environment file:

```sh
chmod 600 .env
set -a; . ./.env; set +a
uvicorn studio_gateway.app:factory --factory --host 127.0.0.1 --port 8080 --no-access-log
```

Local-only API-key authentication is for tests/Codex CLI, not a remote ChatGPT plugin. The gateway refuses to start with local-key auth on a non-loopback public origin. Local /healthz is unauthenticated and contains no private data. Tool discovery is public metadata only; all artifact-control tools require authentication.

## Deploy on existing infrastructure

The planned studio MCP endpoint is `https://pipeline.kizelabs.biz.id/mcp`. In Dokploy, use the repository's Dockerfile, route the domain to container port 8080 with HTTPS, and mount a private persistent directory at `/data`. The Dockerfile runs as UID 10001. Keep the container port private and leave Traefik access logging disabled for the relay route.

1. Choose an existing user-owned VPS/domain, or another already-authorized host. Confirm disk capacity, free/approved budget, HTTPS and outbound Google API access. Do not use Colab as an always-on web host, enable paid resources, or create a public unauthenticated upload service.
2. Configure an established OAuth provider supporting the actual OpenAI MCP OAuth requirements (OAuth authorization code + PKCE S256, appropriate discovery, client registration/pre-registration, and resource/audience binding). Use a single stable owner subject. Use a JWT access token, not an ID token. The gateway verifies RS256 or ES256, issuer, audience `{STUDIO_PUBLIC_BASE}/mcp`, expiration, subject, and scope `studio.transfer`. Configure the authorization server to issue that audience and scope. This package is a resource server, not an authorization server. The Google OAuth client for Colab is not automatically suitable as the relay's authorization server.
3. Set `STUDIO_PUBLIC_BASE=https://your-real-relay-domain`, `STUDIO_SIGNING_KEY`, `STUDIO_OAUTH_ISSUER`, `STUDIO_OAUTH_JWKS`, `STUDIO_OAUTH_SUBJECT`, `STUDIO_OAUTH_SCOPE`. **Remove STUDIO_LOCAL_KEY**. Use an existing reverse proxy such as Caddy, protect the environment, and mount persistent private storage. Bind Uvicorn to loopback or an isolated private container network. Do not enable access logs containing signed URL query strings or Authorization headers. Apply upstream request/time limits and rate limiting; configure proxy timeouts for expected large transfers. TLS is required remotely. Only expose port 443 to the internet; do not expose the app port. Verify exact Host handling; configure the origin deliberately. The prototype rejects any Origin not equal to the configured relay origin; if a legitimate browser client sends a distinct Origin, add only its specifically verified origin after review.
4. Run the gateway using Docker or the existing service manager. Docker image build is supplied but not executed in this environment; local Python and actual HTTP tests were executed. Mount `/data` owned by UID 10001 if using Docker. Keep secret files outside the image and source tree. Disable request/body logs. Use one worker until concurrency and recovery behavior has been independently audited.
5. In ChatGPT custom plugin settings, create **AI Film Studio Transfer Gateway** pointing to the actual HTTPS `/mcp` URL. Select OAuth; use the identity provider's supported registration method and exact ChatGPT callback URI shown by the app. Verify the provider advertises PKCE and accepts `resource` so the JWT audience matches. Discovery URL `/.well-known/oauth-protected-resource/mcp` identifies the protected resource. No hardcoded credentials or invented OAuth browser setup URLs.
6. Link as the permitted owner, run tools/list and a real transfer. The first consent may require Faizal's interaction; no per-file consent should be needed within an authorized workflow, subject to workspace policy. Actual remote OAuth interoperability and refresh behavior must be tested rather than inferred from local JWT tests.

## MCP tools

| Tool | Input | Result |
|---|---|---|
| issue_upload | job, filename, size_bytes, sha256, upload_secret_sha256 | opaque artifact_id, fixed upload URL, expiry; no raw capability |
| get_artifact | artifact_id | transfer status and expected hash/size |
| list_artifacts | optional job | last 100 metadata entries |
| reconcile_expired_uploads | job | marks expired empty tickets; recovers verified final objects; preserves partial or mismatched files for review |
| get_download_link | artifact_id | fresh signed URL and expiry for ready artifact |
| publish_drive | artifact_id | optional; verified private Drive link and metadata |

The five base tools require the owner identity (local tests use the local API key); `publish_drive` appears only when Drive credentials and a destination are configured. Health checks, OAuth resource metadata and MCP tool discovery are public metadata; every tool call and artifact transfer is authenticated. `issue_upload` returns no bearer secret. The Colab kernel retains its secret locally and uses it only for one PUT to the fixed Pipeline origin. A repeat request for the same job, filename, size and hash reuses the artifact record; an already verified object is returned as ready. Existing incomplete files cause an operator-review error and are never deleted by ticket issuance. `reconcile_expired_uploads` changes ticket metadata only: it deletes no files, recovers a final object only after exact size/SHA verification, and preserves partial or mismatched objects for review. `get_download_link` returns a short-lived signed URL; treat it as private while it is valid.

Each object must have a known byte count and hash. Defaults are 2 GiB per artifact, 10 GiB total reserved/ready bytes, 1000 metadata records and a 30-minute upload ticket. Expired pending tickets do not reserve data bytes but count toward the record cap. Do not delete in-flight or unverified objects. A crashed upload or publish may require operator recovery after inspecting the `.part` file, final file/hash and Drive ID. This is a single-owner prototype, not a hardened multi-tenant SaaS.

## Colab transfer

Run the uploader definitions in `scripts/colab_push.py` in the same Colab kernel that has the source file. Prepare the request locally, call `issue_upload` with the returned manifest and commitment, then pass its structured result to `push`:

```python
path = '/content/studio-edge-tts-audition/voiceover.mp3'
intent = prepare_upload(path, 'EDGE-TTS-AUDITION-001')
# Pass intent to MCP issue_upload. It contains no raw upload secret.
ticket = issue_upload_result  # structuredContent from the MCP tool call
result = push(path, ticket)
print({k: result[k] for k in ('id','name','size','sha','status')})
```

Verify `status=ready`, size and SHA-256; call `get_download_link` and provide only the actual returned link. Repeat with WAV, SRT, QA JSON, final MP4 and complete ZIP. A repeated issue call rotates the commitment for the same pending artifact ID; if the runtime kernel was lost, call `prepare_upload` again to create a new secret and then retry the same manifest. If Colab runtime has expired, state that; do not claim original bytes were recovered. Network interruption may require a retry with the current ticket if not committed. Drive publishing uses resumable upload sessions.

## Optional permanent Google Drive delivery

Use separate **user-authorized** Google Drive OAuth credentials stored only on the relay host, not inside Colab and not in Git. Enable Drive API in the authorized project. Use the least privilege that actually gives write access to the target folder. `drive.file` does not automatically grant access to arbitrary existing folders; use a supported file-selection/app-created-folder flow or explicitly authorize broader scope after reviewing the implications. Service accounts cannot own personal My Drive files; do not substitute an unverified service account setup.

Obtain an offline user grant through the standard Google OAuth flow on the user's authorized computer. Store `client_id`, `client_secret` if required, and `refresh_token` in a mode-0600 JSON file outside the project. Set `STUDIO_DRIVE_CREDENTIALS` to its path, `STUDIO_DRIVE_FOLDER` to a private folder the grant can write to, and `STUDIO_DRIVE_READERS` to the authorized recipients' email addresses. Check the folder owner, write access, and inherited permissions before enabling the publisher. It uploads files with job-prefixed names, verifies their checksums, and grants access to the configured readers. Recipients open the links while signed in to a granted account.

## Security and scope

Use only your own studio artifacts; no arbitrary fetch URL, file-system path supplied by the client, arbitrary shell execution, or third-party file hosting. Restrict trusted issuer/subject. Keep credentials separate, protect and rotate signing secrets, review data retention, and ensure Colab use complies with service restrictions. This project does not keep free runtimes alive or consume credits. The relay does not solve upstream Colab OAuth expiry. Current live endpoint checks and remaining production gaps are recorded in [STUDIO_OPERATIONS.md](STUDIO_OPERATIONS.md); local unit tests do not substitute for live transfer, Drive permission, or native attachment tests.

## References

- Colab supported runtime transfer API: https://developers.google.com/colab/api/reference/mcp/tools_list/get_runtime
- OpenAI plugin OAuth: https://developers.openai.com/plugins/build/auth
- MCP transport specification: https://modelcontextprotocol.io/specification/2025-11-25/basic/transports
- Drive uploads: https://developers.google.com/workspace/drive/api/guides/manage-uploads
- Drive permissions: https://developers.google.com/workspace/drive/api/reference/rest/v3/permissions/create
