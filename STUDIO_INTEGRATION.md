# Studio transfer protocol addendum

Status: Pipeline HTTPS health and OAuth resource metadata return 200 with trusted TLS; public MCP initialization and tool discovery work; unauthenticated tool calls are rejected at MCP level. The original Edge TTS outputs were recovered from the existing private Deliverables/EDGE-TTS-TEST-001 Drive folder. Their Drive SHA-256 values match the stored QA report, and each file has the approved individual reader permissions. The requested Colab runtime is gone, so no Colab-to-relay transfer was run. The live gateway container is healthy, but Dokploy's Compose record is stale and lacks the Drive publisher secret/configuration; do not redeploy until its source is reconciled. See [STUDIO_OPERATIONS.md](STUDIO_OPERATIONS.md) for the observed deployment state. No paid service was provisioned. The authenticated gateway upload and publisher tests remain pending.

For each render, export, or narration: in the same Colab kernel run `prepare_upload(path, job)`, then pass its manifest and `upload_secret_sha256` commitment to MCP `issue_upload`. The raw secret remains in the kernel. Pass the tool result to `push(path, ticket)`, which streams bytes to the fixed Pipeline HTTPS host with exact Content-Length, default TLS verification, no redirects and server-side SHA-256 verification. Read back ready state and mint a signed download URL. A repeated manifest reuses the artifact ID; a completed verified object returns ready. Use the direct link for immediate playback. For durable delivery, publish each final artifact to a private Google Drive destination and verify approved reader permissions before returning actual links. Signed URLs expire, so renew with `get_download_link`. Do not use public sharing, reveal raw capabilities or make unrelated files accessible. The source renderer remains native C++/CUDA, FFmpeg remains encoder/mixer, and Edge TTS is for previews/demo subject to usage-rights review.

Command mapping (after live linking):
- TRANSFER STATUS: `list_artifacts`, `get_artifact`.
- FETCH RENDER: `get_download_link` and verify file retrieval. If configured, `publish_drive` for permanent storage.
- PRODUCE GPU: after QA, use the per-file prepare/issue/push/verify/publish protocol.
- EDGE TTS TEST: generate and verify audio then transfer MP3/WAV/SRT/QA/ZIP.

Don't confuse the MCP result text/link with an actual native attachment. If native attachment ingestion is unsupported, give verified downloadable URLs. Never claim a remote transfer succeeded based solely on localhost tests.
