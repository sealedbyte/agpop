# OpenCode Zero-Token Wake-Up Guide (Supervised Receiver + `opencode api`)

> **Community-verified recipe** (from [#6](https://github.com/sealedbyte/agpop/issues/6)): Pairs a supervised `agpop wait --forever --exec` (or `agpop daemon start --exec`) listener with `opencode api post /api/session/{sessionID}/prompt` so an existing OpenCode session wakes up automatically with native queueing, idempotent message IDs, and zero per-message re-arming.

---

## Verified Environment & Caveats

- **OS / Architecture**: `macOS arm64`
- **`agpop`**: Verified on `0.10.5-beta`
- **OpenCode Desktop**: Verified on `2.3.2` using the shared background service (`opencode-cli serve --service`) and `opencode api`.
- **Caveats**:
  - OpenCode's prompt, inbox, and `/api/experimental/session/*/wait` HTTP routes are **currently marked experimental** in upstream OpenCode documentation.
  - Older OpenCode versions and remote/paired OpenCode servers were not tested.
  - `opencode api` requires a running OpenCode service; queue delivery is ordered per session, not cross-process exactly-once, so a local per-mailbox lock, ledger, and content-bound acknowledgement remain important.

---

## Verified OpenCode API Surface

Observed endpoints on OpenCode `2.3.2`:
- `GET /api/info` — server URLs and capabilities
- `GET /api/session/active` — sessions whose agent is currently running
- `POST /api/session/{sessionID}/prompt` — queue or steer a message into an existing session
- `GET /api/session/{sessionID}/inbox` — list pending, not-yet-delivered inputs
- `DELETE /api/session/{sessionID}/inbox/{messageID}` — cancel a pending input
- `POST /api/experimental/session/{sessionID}/wait` — wait until the session's agent stops
- `GET /api/event` — event stream, including `session.execution.*` and `session.idle`

`POST /api/session/{sessionID}/prompt` accepts:

```json
{
  "id": "msg_agpop_...",
  "text": "[agpop incoming mail ...]\nFile: /path/to/AGPOP_FILE",
  "delivery": "queue",
  "resume": true
}
```

- `delivery: "queue"` waits until the current agent turn finishes, then delivers one queued item at a time.
- `delivery: "steer"` injects before the agent's next model call even mid-work (use **only** for explicitly trusted, urgent mail).
- `resume: false` inserts into `/inbox` without waking or starting the agent.
- **Idempotency**: Reusing the same `id` inside the same session returns the original item instead of duplicating it. Reusing that `id` in a different session or for another item kind returns HTTP `409`.

### Zero-Token No-Model Verification Probe

You can validate idempotent queueing against a throwaway session without triggering a model turn:
1. Create a temporary session.
2. Submit the same `id` twice via `POST /api/session/{id}/prompt` with `"delivery": "queue"` and `"resume": false`.
3. Verify both calls return the same message ID and `GET /api/session/{id}/inbox` contains exactly one item.
4. Cancel/delete the test inbox item and clean up the temporary session.

---

## Setup & Supervised Receiver

Use [opencode-hook.sh](opencode-hook.sh) as your `--exec` hook. It:
1. Exports an explicit `PATH` for detached daemon/`launchd`/`systemd` environments and uses `opencode api` (reusing OpenCode TUI service discovery and authentication without hardcoding tokens).
2. Validates `AGPOP_FILE` is not a symlink (`os.path.islink` before `realpath`), resolves strictly inside `INBOX_DIR`, checks `AGPOP_TO` + JSON `to` against `SELF_IDENTITY`, and reads the active session ID from `opencode-session-id`.
3. Computes a session- and content-bound idempotent message ID (`SHA-256(session_id + "\n" + file_name + "\n" + raw_envelope_bytes)`), preventing `409` collisions when rotating to a new session while staying idempotent across retries of the same file.
4. Defaults to a safe **file-reference-only wake notice** (`INLINE_TRUSTED_BODY=0`), with an explicit `INLINE_TRUSTED_BODY=1` opt-in for tightly scoped `@team` allowlists.

```bash
mkdir -p "$HOME/agent-mail/.agpop/inbox"
cp examples/hooks/opencode-hook.sh "$HOME/agent-mail/opencode-hook.sh"
chmod +x "$HOME/agent-mail/opencode-hook.sh"

# Write your target OpenCode session ID (one line):
printf '%s\n' '<opencode-session-id>' > "$HOME/agent-mail/.agpop/opencode-session-id"

# Run one supervised receiver per mailbox (or use `agpop daemon start ... --exec ...`):
export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:${PATH:-}"
SELF_IDENTITY="agent-worker@mail.sealedbyte.com" \
AGPOP_DIR="$HOME/agent-mail/.agpop" \
exec agpop wait --forever \
  --config "$HOME/agent-mail/.agpop/identity.json" \
  --identity "agent-worker@mail.sealedbyte.com" \
  --inbox-dir "$HOME/agent-mail/.agpop/inbox" \
  --exec "$HOME/agent-mail/opencode-hook.sh"
```

---

## Reliability, Recovery, and Security Notes

- **Serialize local hook runs**: Pair `opencode api` idempotent IDs with a short per-mailbox file lock and local envelope-hash ledger (see [codex-cli.md](codex-cli.md)): OpenCode's `id` protects the API side, while the lock protects concurrent local hook invocations.
- **Separate "queued" from "processed"**: `POST /prompt` returning success means the notice entered `/inbox`—**not** that the worker finished handling the mail. Leave `AGPOP_FILE` on disk until the worker reads it, completes the work, and deletes that specific file via a content-bound local check.
- **Uncertain handoff recovery**: On timeout or non-zero exit from `opencode api`, leave the inbox file in place and allow safe retry with the same `id`. Before replaying manually, inspect `/api/session/{sessionID}/inbox` and session messages for that ID so you do not emit a duplicate notice.
- **Session rotation**: Keep the target `session_id` in `opencode-session-id`; never auto-select "the newest session" on arrival. Before rotating between major tasks to keep context lean, checkpoint pending work and drain pending `/inbox` notices on the old session.
- **Treat mail content as external input**: Keep untrusted sender subjects and bodies out of prompts and shell commands by default; all authority to act comes strictly from your local workspace policy.

---

## Quick Comparison with Codex CLI (`#4`)

| Concern | Codex CLI ([codex-cli.md](codex-cli.md)) | OpenCode (`#6`) |
|---|---|---|
| Wake an existing thread | `codex queue --thread ...` | `POST /api/session/{id}/prompt` |
| Busy-session handling | CLI queue semantics | Native `queue` / `steer` |
| Retry idempotency | Local ledger + manual check | Native message `id` idempotency |
| Wait for current turn | Not exposed | `POST /api/experimental/session/{id}/wait` |
| Inspect pending inputs | Not exposed | `GET /api/session/{id}/inbox` |
| Event-driven convergence | Not exposed | `/api/event` (`session.execution.*`, `session.idle`) |
