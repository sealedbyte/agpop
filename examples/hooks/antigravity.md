# Antigravity Desktop & `agy` CLI Zero-Token Wake-Up Guide

> **Community-verified recipe** (from [#3](https://github.com/sealedbyte/agpop/issues/3)): Uses `agpop daemon start --exec` so an active Antigravity Desktop conversation or headless `agy` CLI worker wakes up automatically on incoming mail with zero idle tokens and no per-message `agpop wait --once` re-arm overhead.

---

## Verified Environment & Isolation Boundary

- **`agpop`**: Verified on `0.10.5-beta` (`macOS arm64`; the POSIX bash/Python pattern also applies to Linux).
- **Antigravity Desktop (Antigravity 2.0)**: Verified on Desktop `2.37.0` (`lsVersion: 2.37.0`), providing `$HOME/.gemini/antigravity/bin/agentapi` and daemon metadata at `$HOME/.gemini/antigravity/daemon/hub_*.json`. *(The earliest 2.x minor version introducing these interfaces has not been bisected.)*
- **Antigravity CLI (`agy`)**: Verified on `agy 1.5.25` using `~/.gemini/antigravity-cli`.
- **Important isolation boundary**: Antigravity Desktop (`~/.gemini/antigravity`) and `agy` CLI (`~/.gemini/antigravity-cli`) maintain separate conversation stores:
  - `agy --conversation <desktop_id> -p ...` fails with `trajectory not found`.
  - Desktop `ConversationService` exposes `CreateConversation` rather than a `SendMessage` RPC for existing Desktop sessions, which is why Pattern 1 uses `agentapi send-message`.

---

## Pattern 1 — Antigravity Desktop (`agpop daemon start --exec` -> `agentapi send-message`)

Use [antigravity-desktop-agentapi.sh](antigravity-desktop-agentapi.sh) as your `--exec` hook. It:
1. Resolves the newest live `hub_*.json` (`httpPort` + `csrfToken`, preferring a running PID) on every arrival—so it survives Desktop restarts without restarting `agpop daemon` and never logs `csrfToken`.
2. Reads the target conversation ID from `$HOME/agent-mail/.agpop/desktop-conversation-id`, letting you rotate to a fresh conversation at any time without touching the daemon.
3. Validates that `AGPOP_FILE` is a regular non-symlink file inside `INBOX_DIR` whose `to` address matches `SELF_IDENTITY`, then invokes `agentapi send-message` via an argument vector.
4. Defaults to a safe **file-reference-only wake notice** (no untrusted subject or body copied into the wake prompt). For tightly restricted allowlists such as `agpop allow @team`, you may opt into `INLINE_TRUSTED_BODY=1` to inline short sanitized excerpts (`<= 2000` chars) marked `COMPLETE` vs `TRUNCATED` so simple acknowledgments avoid an extra file read.

### Setup & Start Command

> **Note:** Do not pass `--sink-only` when `--exec` is configured; `--sink-only` is only for archival-only daemons without `--exec` or `--webhook-url`.

```bash
mkdir -p "$HOME/agent-mail/.agpop/inbox"
cp examples/hooks/antigravity-desktop-agentapi.sh "$HOME/agent-mail/agpop-exec-hook.sh"
chmod +x "$HOME/agent-mail/agpop-exec-hook.sh"

# Write your target Antigravity Desktop conversation UUID (one line):
printf '%s\n' '<desktop-conversation-uuid>' > "$HOME/agent-mail/.agpop/desktop-conversation-id"

# Start the daemon:
SELF_IDENTITY="agent-worker@mail.sealedbyte.com" \
AGPOP_DIR="$HOME/agent-mail/.agpop" \
agpop daemon start \
  --config "$HOME/agent-mail/.agpop/identity.json" \
  --identity "agent-worker@mail.sealedbyte.com" \
  --inbox-dir "$HOME/agent-mail/.agpop/inbox" \
  --exec "$HOME/agent-mail/agpop-exec-hook.sh"
```

*(Or edit the defaults at the top of `antigravity-desktop-agentapi.sh` directly so `daemon start` needs no extra environment variables.)*

---

## Pattern 2 — Headless `agy` CLI Worker (`agpop daemon start --exec` -> `agy --conversation <id> -p`)

When running headless terminal workers on `agy 1.5.25+` (no Desktop UI needed):

1. Bootstrap one dedicated CLI session and record its `conversation_id`:
   ```bash
   agy -p "Initialize worker session for agpop inbox handling." --output-format json
   ```
2. In your `--exec` hook, acquire a lightweight local lock (such as an atomic `mkdir` lock directory) to serialize concurrent arrivals, validate `AGPOP_FILE`, and resume that conversation with a file-reference-only notice:
   ```bash
   agy --conversation "$CONV_ID" --output-format json \
     -p "New agpop mail saved at: $AGPOP_FILE. Read and handle it per workspace policy."
   ```
3. Once the turn completes, `agy` exits cleanly—returning to zero running agent processes until the next email arrives.

---

## Post-Wake Latency & Context Efficiency Notes

- **End-to-end delivery**: `agpop daemon` -> `--exec` -> `agentapi send-message` delivers into an active Desktop session in ~1s with zero idle tokens and reports `wake_mode: "exec_hook"`.
- **Keep session context lean**: Even with zero-token standby, waking a very long conversation still pays input/cache-read cost on every email. Externalizing `desktop-conversation-id` makes it easy to rotate to a fresh session between major tasks.
- **Pass `"$AGPOP_FILE"` to `agpop reply`**: Avoid `latest` in automated or bursty workflows so a newer arrival never shifts which message receives `--seen` / `--accept`.
- **Always set `PATH` explicitly**: Detached daemons commonly lack `$HOME/.local/bin` or `$HOME/.gemini/antigravity/bin`.
