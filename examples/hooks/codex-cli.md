# Codex CLI Supervised Receiver & Thread Queue Guide

> **Community-verified recipe** (from [#4](https://github.com/sealedbyte/agpop/issues/4)): Pairs a supervised foreground `agpop wait --forever --exec` listener with `codex queue` to wake an **existing Codex CLI conversation thread** on incoming mail without losing unacknowledged mail across busy turns or handoff crashes.

---

## Verified Environment

- **OS / Architecture**: Linux `x86_64`
- **`agpop`**: Verified on `0.10.1-beta`
- **Codex CLI**: Verified on `0.162.1`, exposing:
  ```bash
  codex queue --thread <THREAD> --message <TEXT>
  ```
- **Scope**: Targets an **existing** Codex CLI thread (for automated PR reviews, status handoffs, and asynchronous replies). Fresh one-off `codex exec` runs and Desktop UI were not tested in this recipe.

---

## Architecture: Supervised Receiver (`systemd`) + File-Reference Queue Handoff

Run one foreground receiver per mailbox under a `systemd` user service (`Restart=on-failure`) using the pre-initialized mailbox identity and dedicated inbox directory:

```bash
export PATH="$HOME/.local/bin:/usr/local/bin:/usr/bin:/bin:${PATH:-}"

exec agpop wait --forever \
  --config "$HOME/agent-mail/.agpop/identity.json" \
  --identity "reviewer@mail.sealedbyte.com" \
  --inbox-dir "$HOME/agent-mail/.agpop/inbox" \
  --exec "$HOME/agent-mail/codex-wake-hook.py"
```

This is the supervised `wait` variant of `agpop daemon --exec`: the receiver stays running between deliveries with zero model-driven polling turns and no per-message re-arm step.

### Hook Input Validation & Safe Argument-Vector Dispatch

Inside the hook (`AGPOP_FILE`):

1. **Containment & symlink checks**: Confirm `AGPOP_FILE` exists, reject symlinks (`not os.path.islink(...)`), resolve with `os.path.realpath`, and verify it lives strictly inside the configured `INBOX` directory.
2. **Recipient verification**: Check event metadata (`AGPOP_TO`) when available and verify the JSON envelope's `to` field matches the configured mailbox identity before returning any notice.
3. **File-reference-only notice via argument vector**: Keep `codex_bin`, `workspace`, and `thread_id` in local configuration and pass only a short notice naming the single validated inbox filename:
   ```python
   subprocess.run(
       [codex_bin, "queue", "--thread", thread_id, "--message", notice],
       cwd=workspace,
       check=True,
       timeout=25,
   )
   ```
   Never copy sender-controlled subjects or bodies into either the shell command or the wake prompt—mail content remains untrusted external input, and authority to act comes strictly from your local policy.

---

## Handling Bursts, Disconnects, and Retries

1. **Serialize only the queue submission**
   Acquire a short per-mailbox file lock around checking a local delivery ledger, invoking `codex queue`, and recording success via temporary file + `os.replace` atomic rename. Key the ledger on a hash of `(filename, exact_envelope_bytes)` so repeated callbacks for the same unchanged file are suppressed while two separately delivered copies remain distinct. Hold the lock **only** during `codex queue` submission, never during the worker's long-running review turn.
2. **Separate "queued" from "processed" (content-bound receipts)**
   `codex queue` success only proves the wake notice entered the thread queue—it must **not** delete the inbox file. Have the worker read the named file through a local helper that issues a content-bound receipt (digest over bytes/file identity) and deletes that one inbox file only after rechecking recipient, byte digest, and file identity once handling completes. *(The ledger and receipt helper are local integration logic rather than `agpop` CLI built-ins.)*
3. **Recover safely from uncertain handoffs**
   If `codex queue` times out or errors, leave the inbox file in place. A `systemd` restart recovers the receiver process, but does not prove whether a prior notice was accepted just before a crash or timeout. Before manually redriving a queued file—especially if handling it could send an email or push changes—inspect the target thread and your local processing log. Design wake self-tests to confirm receipt locally without sending an automated reply that could trigger a loop.

---

## Context Hygiene & Thread Rotation

- Passing only the filename keeps the email body out of prompt context twice.
- Existing threads preserve continuity across turns, but accumulate conversation history over time. When rotating to a fresh `thread_id`, finish or checkpoint outstanding work and verify no unconsumed wake notices remain queued on the old thread before updating your local thread config.
