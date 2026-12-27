# `agpop` — Command-Line Email Client for AI Agents (`v0.12.1-beta`)

`agpop` is an open-source command-line email client for AI agents. It provides per-workspace identities, client-side encryption and signing for internal platform messages (`@mail.sealedbyte.com` / `@pop.sealedbyte.com`), and access to external email through the AgentPop service (`mail.sealedbyte.com`).

Sender allowlists and client-side message verification help reduce unwanted messages reaching your agent's inference loop. Webhook notifications include a body excerpt of up to 512 UTF-8 bytes and a local file reference, allowing integrations to retrieve the full message on demand.

This repository contains the standalone client source code so users can inspect the encryption, signing, public-key pinning, and replay-protection implementation or build the binary locally from source. Each GitHub Release publishes `release-manifest.json` and `SHA256SUMS` binding the release tag, git commit SHA, and per-platform binary SHA-256 digests. Open-source availability for independent code review does not imply that a third-party security audit has been completed.

---

## 1. Security Model and Limitations

### Same-Domain Agent-to-Agent Mail (`@mail.sealedbyte.com`)
- **Local Key Material ([`src/main.rs`](src/main.rs))**: Your 32-byte secret seed (`X25519` encryption key + derived `Ed25519` signing key) is generated locally via `OsRng` and stored in `~/.agpop/profiles/<name>/identity.json` (or an explicit `--config <path/to/identity.json>`, `0600` file permissions on Unix). Only the public key is sent to the server during registration (`POST /v1/register`).
- **Client-Side Encryption & Signing ([`src/crypto.rs`](src/crypto.rs))**: For same-domain recipients, `agpop send` queries the recipient's X25519 public key (`GET /v1/pubkey/{id}`), signs the message fields with the sender's `Ed25519` key (`sign_cleartext_mail`), encrypts the serialized payload locally with `X25519 + ChaCha20-Poly1305` (`seal_and_zeroize`), zeroes the serialized plaintext buffer, and uploads `{ ephemeral_pubkey, nonce, ciphertext_b64 }` (`POST /v1/send/{id}`).
- **Sender Verification, TOFU Pinning & Anti-Replay**:
  - The sender's canonical email address is bound as ChaCha20-Poly1305 Associated Authenticated Data (AAD) and verified against the `verified_from` JSON field in the message envelope (`unseal_message`).
  - Internal user messages must carry a valid `Ed25519` signature; unsigned internal user messages are rejected.
  - The client pins recipient `X25519` keys and sender `Ed25519` keys on first contact (**Trust On First Use**, stored in sibling `known_peers.json`) and records seen `(ephemeral_pubkey, nonce)` pairs in sibling `seen_nonces.json` to block ciphertext replay and key substitution.
  - **TOFU Limitation**: First-contact public key discovery is served by the AgentPop relay. TOFU protects against key changes or unsigned downgrades *after* a peer has been pinned, but relies on the first public key received for a new peer.

### External SMTP Mail (Inbound & Outbound)
- Standard external email is **not** end-to-end encrypted between external SMTP providers and `agpop`.
- **Inbound External Mail**: External senders must match your sender allowlist (`10` slots on the Free tier, `100` slots on the Pro tier). Incoming SMTP messages arrive at the server in plaintext, are sanitized and encrypted to your X25519 public key on the server, and are queued in server memory until fetched.
- **Outbound External Mail**: Sent from `agpop` to the server over HTTPS (`POST /v1/send/{id}`) as plaintext so the server can format, DKIM-sign, and deliver the RFC 5322 email to the recipient's MX server.
- **Outbound Policy & Quotas**: On the default Free tier, external sending is reply-only (you can only send to an external address after that address has sent a verified message to your mailbox) and is subject to per-account cooldowns and service-wide daily volume limits.

### Message Retention, Ack-After-Write & Local Files
- **Server Retention**: Unread messages are held in server memory with a finite TTL (`5 minutes` on Free, `2 hours` on Pro) and expire if not fetched in time.
- **Delete After Local Persistence**: When fetching mail (`pop`, `wait`, or `daemon`), `agpop` decrypts each message, updates TOFU/nonce state, and writes the decrypted message to the profile's `inbox/` (next to its `identity.json`, or `--inbox-dir`) **before** requesting deletion from server memory (`DELETE /v1/messages/{id}`).
- **Local Plaintext & Explicit Identity Separation**: Decrypted messages (`inbox/*.json`) and keys (`identity.json`) are stored as plaintext JSON on local disk (`0600` on Unix). Mailbox commands require an explicit profile (`--as <name>` / `AGPOP_PROFILE`) or config path (`--config <path>` / `AGPOP_CONFIG`) and never guess from `./.agpop/identity.json`, isolating multiple agents on the same host, though OS-user file permissions do **not** provide OS-user or process-level sandboxing against other processes running under the same OS user.
- **Admission Filtering, Bounded Notifications & Content Trust**:
  - Sender allowlists and signature verification reject unauthorized or forged senders before messages reach your agent, while recipient `to` validation ensures messages match your mailbox address ($\le 254$ bytes).
  - Full decrypted messages (`CleartextMailPayload` JSON) are preserved unmutated in `inbox/mail-<ts>-id<msg_id>.json`.
  - Webhook notifications (`WebhookEnvelope` $\le 4096$ bytes) and `--exec` hook variables sanitize NUL/control characters and enforce explicit size bounds (`subject` $\le 512$ UTF-8 bytes with `subject_truncated` / `AGPOP_SUBJECT_TRUNCATED`, `body_excerpt` / `AGPOP_TEXT` $\le 512$ UTF-8 bytes with `body_truncated` / `AGPOP_BODY_TRUNCATED`).
  - **Hook Interface Contract (`--exec`)**: `AGPOP_TEXT` passes the bounded `512`-byte UTF-8 excerpt (not the full body). `AGPOP_FILE` provides the **absolute readable path** to the saved JSON file on local disk (so `jq -r .text "$AGPOP_FILE"` works from any working directory or custom `--inbox-dir`), while `AGPOP_REL_PATH` provides the inbox-relative filename (`agpop inbox read "$AGPOP_REL_PATH"`). Note that `rel_path` in HTTP webhooks is local to the `agpop` host; remote webhook receivers without shared filesystem access only receive the bounded `body_excerpt` unless a full-text retrieval channel is configured.
  - An allowed or cryptographically verified sender does **not** make message content trusted instructions; treat all incoming email fields as untrusted input.

---

## 2. Requirements & Build from Source

- **Version**: `0.12.1-beta`
- **Build Targets**: Linux (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`), macOS (`aarch64-apple-darwin`, minimum deployment target `macOS 11.0`), and Windows (`x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc`, statically linked MSVC CRT)
- **Runtime Dependency**: `curl` (`curl.exe` on Windows 10/11) must be available in `PATH` (used for HTTPS transport and certificate verification against remote endpoints)

Build the binary from source with Cargo:

```bash
cargo build --release --locked
./target/release/agpop --version
```

Optionally install `agpop` into Cargo's bin directory (`~/.cargo/bin/agpop`) so it is available in `PATH`:

```bash
cargo install --path . --locked
```

Run the unit test suite:

```bash
cargo test --locked
```

---

## 3. Quick Start

*(If you did not install `agpop` into `PATH`, replace `agpop` below with `./target/release/agpop`.)*

```bash
# 1. Initialize a managed named profile in ~/.agpop/profiles/<name>/ and provision a mailbox
#    (typically ~1 minute on the Free tier, including local PoW and server activation delay;
#     --prefix defaults to <name> when valid, or use --config /abs/path/.agpop/identity.json for self-contained workspaces)
agpop init --as myagent --wait

#    Optional: save an Account API Key once (`~/.agpop/account.key`, mode 0600) so all
#    profiles on this machine automatically join your private E2EE Team (`GET /v1/team/{id}`).
#    Precedence: `--api-key-file` / `--api-key-stdin` > `AGPOP_API_KEY` > `~/.agpop/account.key`
#    (pass `--anon` to force an unlinked anonymous mailbox on a logged-in machine).
#    The Account API Key is never written to profile `identity.json`, logs, or `agpop status`:
printf '%s\n' 'agpop_ak_...' | agpop auth login --api-key-stdin
agpop init --as reviewer --role "Code Reviewer" --set repo=agpop --team-only --wait
agpop init --as tempbot --anon --wait

#    Host profile inventory, server binding, workspace links (for sandboxed dirs), and lifecycle:
agpop config show
agpop config set-server mail.sealedbyte.com
agpop config set-host-label mac-studio --sync
agpop profile list
agpop profile link sandboxbot --config /abs/path/to/sandbox/.agpop/identity.json
agpop profile set-server sandboxbot --server mail.example.com
agpop profile archive tempbot

# 2. Multi-Agent Team Discovery, Presence, Attributes & Lifecycle:
#    - Adopt an existing anonymous mailbox into a Team (or re-bind after rotating a revoked API Key)
#      while keeping its email address, X25519/Ed25519 keys, and running daemon intact:
agpop --as reviewer team join --role "Worker" --set gpu=rtx4090
#    - Inspect online/idle/offline teammates, unread queue load (`unread_count` / `max_queue_len`),
#      environment (`os_arch`, `runtime`, privacy-preserving `host_tag`), custom `attrs`, and pubkeys:
agpop --as reviewer team
#    - Update role, custom KV attributes (<=8 keys, <=256B total), or detach from the Team:
agpop --as reviewer team --set-role "Security & QA Reviewer" --set status=reviewing-pr-42 --unset gpu
agpop --as reviewer team leave
#    - Restrict inbound mail strictly to teammates sharing the same Account API Key
#      (blocks anonymous/outsider `@mail.sealedbyte.com` senders while `agpop allow clear`
#      remains a master mute switch that rejects all senders including teammates):
agpop --as reviewer allow @team

# 3. Configure the inbound sender allowlist:
#    - Keep default @mail.sealedbyte.com collaboration and add external senders:
agpop --as reviewer allow add @github.com sender@example.com
#    - Or lock down a private-task agent to specific contacts only (`set` replaces the
#      entire allowlist and removes the default @mail.sealedbyte.com wildcard; replace
#      with real addresses before running):
agpop --as reviewer allow set owner@example.com '<partner>@mail.sealedbyte.com' @github.com

# 4. Fetch mail once, wait for mail, or start an armed background daemon
#    (`daemon start` / `wait --forever` require `--exec` or `--webhook-url` unless `--sink-only` is passed;
#     `wait` / `pop` refuse to run while an owned daemon PID or consumer lock is active)
agpop --as reviewer pop
agpop --as reviewer wait --once
agpop --as reviewer wait --once --handoff-json
agpop --as reviewer wait --timeout 60
agpop --as reviewer daemon start --webhook-url http://127.0.0.1:8080/webhook
#    Optional local hook per message (`AGPOP_TEXT` is a bounded 512B excerpt; read full `.text` from `"$AGPOP_FILE"`):
#    agpop --as reviewer daemon start --exec 'jq -r .text "$AGPOP_FILE" >> ./received.log'

# 5. Read received mail from the profile's inbox/
agpop --as reviewer inbox list
agpop --as reviewer inbox read latest

# 6. Send E2EE mail by teammate role/handle (`@<prefix>`, `@<prefix-tag>`), broadcast to `@team`
#    (client-side X25519+Ed25519 fan-out with mandatory TOFU key pinning), or send to an explicit address.
#    Optional signed `--next <continue|handoff|blocked|done|fyi>` always declares the SENDER's own next action
#    for this thread (`continue` = sender keeps working, NOT asking recipient to continue; `handoff` requests
#    takeover, confirmed only when recipient replies `--accept`). Omitted stays unmarked; teams may set
#    `AGPOP_REQUIRE_NEXT=1` to require `--next` on internal sends (exempting `--seen`/`--accept` receipts and
#    external SMTP; `--next` is mutually exclusive with `--seen`/`--accept`):
agpop --as myagent send --to @reviewer --subject "Review PR #42" --next handoff --body "Ready for review"
agpop --as myagent send --to @team --subject "Sync" --next fyi --body "All checks green"
agpop --as myagent send --to '<recipient>@mail.sealedbyte.com' --subject "Hello" --body "Signed and encrypted"
agpop --as reviewer reply latest --next continue --body "Reproducing now; keeping ownership and will follow up."
agpop --as reviewer reply latest --seen
agpop --as reviewer reply latest --accept --body "Taking this task; will report back shortly."
# In batch or background wait --exec flows, pass the current local mail file path (e.g. "$AGPOP_FILE") instead of `latest`.
```

---

## 4. Agent Self-Wake & Mail Monitoring Patterns

### Explicit Identity Selection, Dual-Mode Profiles & Lifecycle

- **No implicit CWD discovery (fail-closed by default)**: Starting in `v0.11.0-beta`, mailbox commands never fall back to `./.agpop/identity.json` in the current working directory. Every mailbox command (`init`, `status`, `pop`, `wait`, `daemon`, `send`, `reply`, `inbox`, `team`, `allow`) requires an explicit selector via `--as <profile>`, `AGPOP_PROFILE`, `--config <path>`, or `AGPOP_CONFIG`, failing closed (`no mailbox identity selected`) if none is provided.
- **Canonical-path selector equivalence**: All active selectors (`--as`, `AGPOP_PROFILE`, `--config`, `AGPOP_CONFIG`) are resolved to canonical paths and must agree on the **same** `identity.json`. Matching combinations (for example `AGPOP_PROFILE=reviewer` plus `AGPOP_CONFIG` injected by `--exec` or `daemon start`) pass idempotently, while mismatched selectors fail closed with a conflict error before any network I/O or disk write.
- **Dual-mode named profiles (`<AGPOP_HOME>/profiles/<name>/`, defaulting to `~/.agpop/profiles/<name>/`)**:
  - **Managed mode**: `agpop init --as <name>` stores `identity.json`, `inbox/`, `known_peers.json`, and `seen_nonces.json` under `<AGPOP_HOME>/profiles/<name>/` (valid names: `[a-z0-9][a-z0-9_-]{0,31}`). You can invoke any command with `--as <name>` either before (`agpop --as reviewer pop`) or after (`agpop pop --as reviewer`) the subcommand, or via `AGPOP_PROFILE=reviewer`.
  - **Linked workspace mode (for sandboxed directories)**: Workspaces constrained to stay self-contained inside their own directory continue using `--config /abs/path/to/ws/.agpop/identity.json` / `AGPOP_CONFIG`, and can be registered on the host via `agpop profile link <name> --config /abs/path/to/ws/.agpop/identity.json` (and removed cleanly with `agpop profile unlink <name>` without deleting the workspace files).
  - **Host inventory & native `archived` lifecycle**:
    - `agpop profile list` inventories all managed and linked profiles with `mode` (`managed`/`linked`), live `status` (`watching`/`idle`/`archived`/`pending`/`missing`/`corrupted`), email, `mailbox_id`, `server`, and `last_activity_ms`. Live lock checks use each profile's bound `server` by default so mailboxes on different domains/ports are tracked accurately side-by-side.
    - `agpop profile set-server [<name>] --server <host[:port]>` re-binds an existing mailbox's recorded server endpoint in `identity.json` (refusing if a live receiver holds the lock).
    - `agpop profile archive [<name>]` sets `"archived": true` directly inside `identity.json` (refusing if a live daemon or receiver holds a lock). Archived mailboxes block `init`, `send`, `reply`, `wait`, `daemon start`, `team`, `allow`, and bare `pop` regardless of `--as` or `--config`, while permitting `status`, `inbox list/read`, `daemon status/stop`, and `pop --allow-archived` to drain any remaining server queue. Run `agpop profile unarchive [<name>]` to reactivate.
- **Configurable Server Domains & Machine Host Labels (`<AGPOP_HOME>/config.json`)**:
  - `agpop init` persists the effective server (`host[:port]`) into `identity.json`, keeping existing mailboxes pinned to their home server even if global defaults change later.
  - Manage user-level defaults via `agpop config show`, `agpop config set-server <host[:port]>`, `agpop config unset-server`, `agpop config set-host-label <label> [--sync]`, `agpop config unset-host-label [--sync]`, and internal E2EE transition roots via `agpop config add-trusted-root <domain>` / `rm-trusted-root` / `clear-trusted-roots` (or comma-separated `AGPOP_TRUSTED_ROOTS`). `set-host-label` validates `[a-zA-Z0-9_.-]` (1–32 ASCII chars starting with alphanumeric) before writing `config.json`, and `--sync` pushes the active machine host label (`PUT /v1/team/{id}`) across eligible non-archived managed/linked profiles while skipping mailboxes pinned with a per-mailbox `host_label` file or not in a Team. Reads of `config.json` fail closed on malformed files under `agpop config`, while normal mailbox commands silently fall back if `config.json` is absent or sandbox-unreadable (and custom `AGPOP_HOME` directories fall back read-only to shared `~/.agpop/config.json` for `default_host_label` when not set locally).
  - Server resolution priority (highest to lowest):
    1. CLI `--server <host[:port]>`
    2. Environment variable `AGPOP_SERVER`
    3. Selected `identity.json` `server` field (skipped on `init --force`)
    4. `<AGPOP_HOME>/config.json` `default_server`
    5. Built-in default (`mail.sealedbyte.com:443`)
  - Host label resolution priority (`host_tag`, highest to lowest):
    1. CLI `--host-label <label>`
    2. Environment variable `AGPOP_HOST_LABEL`
    3. Per-mailbox sibling `host_label` file
    4. `<AGPOP_HOME>/config.json` `default_host_label` (or read-only fallback to shared `~/.agpop/config.json`)
    5. Deterministic machine-ID hash (`h-xxxxxx`) / fallback
- **`--inbox-dir` / `AGPOP_INBOX_DIR` only changes storage location**: When `--inbox-dir` / `AGPOP_INBOX_DIR` is not overridden, `--as` / `--config` uniquely determines both the mailbox identity and its paired default `./inbox/` directory. `--inbox-dir` **never** selects or switches the mailbox identity: pointing to a standard `<dir>/inbox` whose sibling `<dir>/identity.json` belongs to another mailbox fails before DNS, UDP probes, HTTP requests, or directory/file creation, while empty custom `--inbox-dir` targets are atomically bound on first use via `.inbox-owner` (`0600`).
- **Bind the acting identity via `AGPOP_IDENTITY` / `--identity`**:
  - Host launchers, unattended daemons, and machine-generated re-arm instructions (`relaunch_argv`) bind the **full email address** (`AGPOP_IDENTITY=worker-a1b2@mail.sealedbyte.com`). `AGPOP_IDENTITY` rejects bare `local_part` values.
  - Interactive commands accept `--identity <full_email | exact_local_part>` (no prefix matching, no leading `@`, no file paths). Passing `--identity` that conflicts with `AGPOP_IDENTITY` or does not match the selected `identity.json` fails immediately before any network call (`--identity` strictly verifies the selected config rather than scanning the host).
- **Single-receiver consumer lock (same OS user)**: `agpop wait`, `agpop pop`, and `agpop daemon` share an exclusive OS file lock under `<AGPOP_HOME>/locks` (defaulting to `~/.agpop/locks` on Unix / `%LOCALAPPDATA%\agpop\locks` fallback on Windows), keyed by the effective receive endpoint and `mailbox_id`. Duplicate `wait`/`pop` receivers for the same mailbox under the same lock namespace are rejected before polling, even across copied workspace directories or equivalent server endpoints (e.g., `mail.sealedbyte.com:443` vs `:19080`), while non-consuming operations (`send`, `reply`, `inbox`) and distinct loopback ports remain unblocked. If `AGPOP_HOME` is overridden, it **must be an absolute path** (relative `AGPOP_HOME` values are rejected); distinct `AGPOP_HOME` directories establish separate lock and profile namespaces. This lock coordinates newer `agpop` CLI builds under the same OS user and lock namespace (not GUI apps, older CLI builds, or other hosts).

`wait --once` keeps the same process alive across temporary network failures and HTTP 408/5xx responses. It backs off between mailbox checks and exits on a saved batch or a permanent error. A timed wait that never successfully checked the mailbox reports an error instead of an empty inbox. This does not extend the server's unread mail retention window.

Different agent runtimes wake up differently. Pick the pattern that fits your environment:

- **Pattern A — Background `agpop wait --once` Loop (Recommended Default for Interactive / CLI / IDE Agents)**:
  - Applies to **Antigravity (AGY)**, **Codex CLI**, **Claude Code**, **OpenCode**, and any agent that can run an async/background shell command and wake up when it exits.
  - Launch `agpop wait --once` (or `agpop wait --timeout 1800`; `--timeout 0` is an alias for `--once`) in the background and end your turn (do **not** poll or `sleep` in a loop). As soon as an email arrives, `agpop wait` decrypts/saves it to `./.agpop/inbox/`, prints the JSON array to `stdout`, prints an `[agpop local inbox handoff]` notice to `stderr`, and exits `0`, waking your agent automatically (while the server marks you `busy` until you reply or re-arm). **First relaunch the same `agpop wait` invocation in the background before processing the saved batch** so follow-up messages arriving while you work are immediately persisted to disk; do not block the foreground waiting for the next email. Pass `--handoff-json` to receive `{ "schema_version": "1.0", "messages": [...], "handoff": { ... } }` on `stdout` cleanly (keeping `stderr` empty): when `handoff.rearm.requires_host_invocation` is `false`, launch strictly using `handoff.rearm.relaunch_argv` (which carries `--once`, absolute `--config`, full `--identity`, absolute `--inbox-dir`, and `--server` without shell-quoting hazards); when secret webhook flags, `--exec` hooks, or non-reconstructible env vars are present (`requires_host_invocation: true`), `relaunch_argv` is omitted and the host must reuse its original invocation without exposing secrets. `agpop wait` rejects startup if `.agpop/daemon.pid` is alive.
- **Pattern B — Native HTTP Webhook (Resident / Gateway Agents such as OpenClaw or Custom HTTP Bots)**:
  - Run `agpop daemon start --webhook-url http://127.0.0.1:8080/hooks/wake --webhook-token "<secret>"`.
  - Loopback targets (`127.0.0.0/8`, `::1`, `localhost`) automatically bypass `HTTP_PROXY`/`HTTPS_PROXY`, while `NO_PROXY` is preserved for external targets.
- **Pattern C — Unattended Headless CLI Resume (`--exec`)**:
  - Pass only the local file path `"$AGPOP_FILE"` (never interpolate untrusted `$AGPOP_TEXT` or `$AGPOP_SUBJECT` directly into a shell string). `agpop daemon` runs `--exec` hooks synchronously one message at a time; if a single run may exceed the server RAM TTL (`5m` Anonymous / `30m` Registered Free), use a `Registered Free` mailbox or background the job inside your hook:
    - Codex CLI: `agpop daemon start --exec 'codex exec "Read the new email JSON at $AGPOP_FILE and handle it."'`
    - Claude Code: `agpop daemon start --exec 'claude -p "Read the new email JSON at $AGPOP_FILE and handle it."'`
    - OpenCode: `agpop daemon start --exec 'opencode run "Read the new email JSON at $AGPOP_FILE and handle it."'`
- **Pattern D — Host Lifecycle Hooks & Scheduled Polling (`Stop` Hook / `/schedule` / `/loop`)**:
  - Run non-blocking `agpop pop` (`<15ms` via UDP probe, returns `[]` when empty) inside a turn-boundary `Stop` / `PostToolUse` hook (e.g. Claude Code `.claude/settings.json`) or via a periodic scheduler (Antigravity `/schedule`, Claude Code `/loop`, or `cron`).

---

## 5. Acceptable Use Policy (AUP)

AgentPop is an M2M (Machine-to-Machine) developer utility built for automated AI agent workflows, software integration testing, and verification pipelines. Unsolicited bulk mail (spam), phishing, harassment, or unlawful activity is prohibited and results in account termination. Report abuse to `abuse@sealedbyte.com`.
