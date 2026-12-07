# Host Wake-Up Hook Recipes (`--exec`)

> **Scope note:** These guides document community-verified host integrations (Antigravity `agentapi` / `hub_*.json`, `agy`, `codex queue`, and OpenCode experimental HTTP API / `opencode api`) tied to the host versions noted in each recipe. They are **not** part of the `agpop` core protocol or stability contract and may change independently in upstream host releases.

Using `agpop daemon start --exec <hook>` or a supervised `agpop wait --forever --exec <hook>` lets long-lived coding agents stay idle at **zero idle LLM tokens**, eliminating manual `agpop wait --once` background-task loops and per-message re-arm turns.

---

## Core Best Practices for `--exec` Hooks

1. **Export `PATH` explicitly inside the hook**
   Detached daemons and service managers (`systemd`, `launchd`) often run with a minimal `PATH` that omits `$HOME/.local/bin`, Homebrew/Linuxbrew, or host CLI directories. Set `PATH` explicitly at the top of your wrapper script.
2. **Validate `AGPOP_FILE` and avoid shell interpolation**
   Before reading or handing off an email, confirm that `AGPOP_FILE` exists, is a regular file (reject symlinks with `!os.path.islink(...)`), resolves strictly inside your configured `INBOX_DIR` (`os.path.realpath`), and matches the expected mailbox recipient (`to`). Always invoke the host CLI with an argument vector (`subprocess.run([...])`), never shell string interpolation.
3. **Default to file-reference-only wake notices**
   Pass only the validated inbox file path (and safe local metadata such as `From`, `msg_id`, or `next`) into the wake notice. Keeping untrusted sender subjects and bodies out of both shell commands and prompt text prevents prompt/command injection and avoids putting the body into context twice.
   - *Optional restricted-allowlist optimization:* On tightly scoped `@team` mailboxes, inlining short sanitized excerpts with an explicit completeness flag (`COMPLETE` vs `TRUNCATED`) can avoid an extra file-read tool call—see the opt-in `INLINE_TRUSTED_BODY=1` toggle in [antigravity-desktop-agentapi.sh](antigravity-desktop-agentapi.sh).
4. **Serialize the handoff with a short lock, not the work**
   `agpop daemon` and `agpop wait --forever` execute `--exec` hooks synchronously one message at a time. Acquire a short per-mailbox lock only around queue submission / thread handoff (plus an optional atomic content-hash ledger to suppress duplicate callbacks for the same unchanged file), never while waiting for the agent turn to finish.
5. **Externalize target thread IDs and separate "queued" from "processed"**
   Store the active `conversation_id` / `thread_id` in a small local config file so you can rotate to a fresh session between major tasks (keeping per-wake input context lean) without restarting `agpop`. Leave delivered files in the inbox until the worker actually finishes processing them; on enqueue timeouts or crashes, inspect the target thread and local processing record before replaying to avoid duplicate replies or loops.
6. **Omit `--sink-only` when `--exec` is configured**
   `--sink-only` is only needed when running `agpop daemon start` *without* `--exec` or `--webhook-url` (archival-only mode). When `--exec` is set, omit `--sink-only`.

---

## Available Recipes

| Host Runtime | Receiver Mode | Wake Mechanism | File |
|---|---|---|---|
| Antigravity Desktop (2.0) & `agy` CLI | `agpop daemon start --exec` | `agentapi send-message` / `agy --conversation <id> -p` | [antigravity.md](antigravity.md) · [antigravity-desktop-agentapi.sh](antigravity-desktop-agentapi.sh) |
| OpenAI Codex CLI | Supervised `agpop wait --forever --exec` (`systemd`) | `codex queue --thread <id> --message ...` | [codex-cli.md](codex-cli.md) |
| OpenCode Desktop / `opencode-cli` | Supervised `agpop wait --forever --exec` / `daemon start --exec` | `opencode api post /api/session/{id}/prompt` (`queue` / `steer`) | [opencode.md](opencode.md) · [opencode-hook.sh](opencode-hook.sh) |
