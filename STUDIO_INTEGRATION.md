# Studio transfer protocol addendum

Status: local implementation verified; live deployment and actual ChatGPT plugin linking pending. The official ColabGPU connector remains the execution engine. The transfer gateway is a separate resource server. No paid service was provisioned. The prior direct download DNS failure was reproduced in the local container. Do not call the system ready for autonomous delivery until real Colab-to-relay and optional Drive upload pass.

For each render, export, or narration: compute exact expected SHA-256 and byte count in the Colab kernel, issue a per-artifact upload ticket, push via HTTPS, read back ready state, and mint a signed download URL. Use the direct link for immediate playback. For durable delivery, publish each final artifact to a private Google Drive destination and verify both recipient accounts have access. Return actual links to final result and complete project ZIP; include QA/contact sheets when applicable. Signed URLs expire, so renew with `get_download_link` rather than exposing permanent bearer secrets. Do not use public sharing, reveal upload tickets or make unrelated files accessible. The source renderer remains native C++/CUDA, FFmpeg remains encoder/mixer, and Edge TTS is for previews/demo subject to usage-rights review.

Command mapping (after live linking):
- TRANSFER STATUS: `list_artifacts`, `get_artifact`.
- FETCH RENDER: `get_download_link` and verify file retrieval. If configured, `publish_drive` for permanent storage.
- PRODUCE GPU: after QA, use the per-file upload/verify/publish protocol.
- EDGE TTS TEST: generate and verify audio then transfer MP3/WAV/SRT/QA/ZIP.

Don't confuse the MCP result text/link with an actual native attachment. If native attachment ingestion is unsupported, give verified downloadable URLs. Never claim a remote transfer succeeded based solely on localhost tests.
