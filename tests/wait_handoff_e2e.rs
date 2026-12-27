use agentpop::client::{
    INBOX_OWNER_FILE, InboxOwnerRecord, PollResponse, generate_fresh_identity,
    resolve_absolute_path, save_identity,
};
use agentpop::crypto::{
    generate_logical_message_id, seal_and_zeroize, sha256_hex, sign_cleartext_mail, unseal_message,
};
use agentpop::types::{CleartextMailPayload, SealedMessage};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

fn unique_test_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("agpop_e2e_{tag}_{}_{}", std::process::id(), nanos));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn waiting_process_survives_reset_and_503_but_honors_fatal_errors_and_deadline() {
    let ws = unique_test_dir("wait_reconnect");
    let (to, pk) = setup_workspace_identity(&ws, 7012, "worker");
    let relay = MockRelay::start(7012).await;
    relay.enqueue(make_signed_sealed_msg(&[11;32], "boss@mail.sealedbyte.com", &pk, &to, 123, 1_760_000_001_000, "Recovered mail", "payload"));
    let run = |args: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_agpop"));
        clear_agpop_env(&mut cmd);
        cmd.current_dir(&ws)
            .args(args)
            .args(["--config", ".agpop/identity.json", "--server", &relay.addr.to_string()])
            .stdout(Stdio::piped()).stderr(Stdio::piped());
        tokio::task::spawn_blocking(move || {
            let mut child=cmd.spawn().unwrap();
            let deadline=std::time::Instant::now()+Duration::from_secs(30);
            while child.try_wait().unwrap().is_none() {
                if std::time::Instant::now()>=deadline {child.kill().unwrap();child.wait().unwrap();panic!("wait process did not finish");}
                std::thread::sleep(Duration::from_millis(20));
            }
            child.wait_with_output().unwrap()
        })
    };
    for (args,codes,reason) in [
        (vec!["pop"],vec![503],"503"),(vec!["pop"],vec![0,0,0],""),
        (vec!["wait","--once"],vec![401],"401"),(vec!["wait","--once"],vec![410],"410"),
        (vec!["wait","--timeout","1"],vec![502],"502"),
    ] {
        *relay.faults.lock().unwrap()=codes.into();
        let started=std::time::Instant::now();
        let out=run(&args).await.unwrap();
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains(reason));
        if args.contains(&"--timeout") {assert!(started.elapsed()<Duration::from_secs(3));}
    }
    *relay.faults.lock().unwrap()=vec![0,503].into();
    let out=run(&["wait","--once"]).await.unwrap();
    assert!(out.status.success(), "{}",String::from_utf8_lossy(&out.stderr));
    let stderr=String::from_utf8(out.stderr).unwrap();
    assert_eq!(stderr.matches("retrying mailbox check").count(),1);
    assert_eq!(stderr.matches("mail polling recovered").count(),1);
    assert!(stderr.contains("[agpop local inbox handoff]"));
    assert!(ws.join(".agpop/inbox/mail-1760000001000-id123.json").is_file());
    fs::remove_dir_all(ws).unwrap();
}

fn canonical_path(p: &Path) -> PathBuf {
    resolve_absolute_path(p)
}

#[allow(clippy::too_many_arguments)]
fn make_signed_sealed_msg(
    sender_seed: &[u8; 32],
    sender_email: &str,
    rcpt_pk: &[u8; 32],
    rcpt_email: &str,
    msg_id: u64,
    received_at_ms: u64,
    subject: &str,
    body: &str,
) -> SealedMessage {
    let mut clear = CleartextMailPayload {
        from: sender_email.to_string(),
        to: rcpt_email.to_string(),
        subject: subject.to_string(),
        text: body.to_string(),
        received_at_ms,
        ..Default::default()
    };
    sign_cleartext_mail(sender_seed, &mut clear);
    let mut pt = serde_json::to_vec(&clear).unwrap();
    let (eph, nonce, ct) = seal_and_zeroize(rcpt_pk, &mut pt, sender_email).unwrap();
    serde_json::from_value(serde_json::json!({
        "msg_id": msg_id,
        "received_at_ms": received_at_ms,
        "expires_at_ms": received_at_ms + 3_600_000,
        "ephemeral_pubkey": eph,
        "nonce": nonce,
        "ciphertext_b64": ct,
        "verified_from": sender_email,
    }))
    .unwrap()
}

struct MockRelay {
    faults: Arc<Mutex<VecDeque<u16>>>,
    addr: SocketAddr,
    queue: Arc<Mutex<VecDeque<SealedMessage>>>,
    udp_probes: Arc<AtomicUsize>,
    delete_wake_once_exit_count: Arc<AtomicUsize>,
    polled_mailbox_ids: Arc<Mutex<Vec<u64>>>,
    pubkey_routes: Arc<Mutex<BTreeMap<u64, serde_json::Value>>>,
    recorded_sends: Arc<Mutex<Vec<(u64, String)>>>,
    _tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl MockRelay {
    async fn start(_mailbox_id: u64) -> Self {
        let mut bound = None;
        for _ in 0..16 {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = tcp.local_addr().unwrap();
            if let Ok(udp) = UdpSocket::bind(addr).await {
                bound = Some((tcp, udp, addr));
                break;
            }
        }
        let (tcp, udp, addr) = bound.expect("bind dual tcp/udp loopback relay");
        let queue: Arc<Mutex<VecDeque<SealedMessage>>> = Arc::new(Mutex::new(VecDeque::new()));
        let udp_probes = Arc::new(AtomicUsize::new(0));
        let delete_wake_once_exit_count = Arc::new(AtomicUsize::new(0));
        let polled_mailbox_ids: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
        let pubkey_routes: Arc<Mutex<BTreeMap<u64, serde_json::Value>>> =
            Arc::new(Mutex::new(BTreeMap::new()));
        let recorded_sends: Arc<Mutex<Vec<(u64, String)>>> = Arc::new(Mutex::new(Vec::new()));

        let udp_queue = queue.clone();
        let udp_probes_bg = udp_probes.clone();
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            while let Ok((_n, peer)) = udp.recv_from(&mut buf).await {
                udp_probes_bg.fetch_add(1, Ordering::SeqCst);
                let has_msgs = !udp_queue.lock().unwrap().is_empty();
                let resp = [1u8, u8::from(has_msgs), 1u8, 0u8];
                let _ = udp.send_to(&resp, peer).await;
            }
        });

        let http_queue = queue.clone();
        let faults = Arc::new(Mutex::new(VecDeque::<u16>::new()));
        let http_faults = faults.clone();
        let delete_wake_bg = delete_wake_once_exit_count.clone();
        let polled_bg = polled_mailbox_ids.clone();
        let pubkey_bg = pubkey_routes.clone();
        let sends_bg = recorded_sends.clone();
        let http_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = tcp.accept().await {
                let q = http_queue.clone();
                let faults = http_faults.clone();
                let del_wake = delete_wake_bg.clone();
                let polled = polled_bg.clone();
                let pk_routes = pubkey_bg.clone();
                let sends = sends_bg.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let hdr_end;
                    loop {
                        let n = match sock.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            hdr_end = pos + 4;
                            break;
                        }
                    }
                    let hdr_str = String::from_utf8_lossy(&buf[..hdr_end]).to_string();
                    let content_len = hdr_str
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                v.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    while buf.len() < hdr_end + content_len {
                        let n = match sock.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    let req_line = hdr_str.lines().next().unwrap_or("");
                    let body_bytes = &buf[hdr_end..buf.len().min(hdr_end + content_len)];

                    let extract_id = |prefix: &str| -> Option<u64> {
                        req_line
                            .strip_prefix(prefix)
                            .and_then(|s| s.split(['?', ' ']).next())
                            .and_then(|s| s.parse::<u64>().ok())
                    };

                    let (status, json_body) = if let Some(req_id) = extract_id("GET /v1/messages/") {
                        polled.lock().unwrap().push(req_id);
                        let fault = faults.lock().unwrap().pop_front();
                        if let Some(code) = fault {
                            if code == 0 {
                                #[allow(deprecated)]
                                sock.set_linger(Some(Duration::ZERO)).unwrap();
                            } else {
                                let response = format!("HTTP/1.1 {code} fault\r\nContent-Length: 0\r\n\r\n");
                                sock.write_all(response.as_bytes()).await.unwrap();
                            }
                            return;
                        }
                        let msgs: Vec<SealedMessage> = q.lock().unwrap().iter().cloned().collect();
                        let resp = PollResponse {
                            id: req_id,
                            count: msgs.len(),
                            remaining_slots: 10usize.saturating_sub(msgs.len()) as u64,
                            messages: msgs,
                        };
                        ("200 OK", serde_json::to_string(&resp).unwrap())
                    } else if let Some(req_id) = extract_id("DELETE /v1/messages/") {
                        polled.lock().unwrap().push(req_id);
                        if req_line.contains("wake=once_exit") {
                            del_wake.fetch_add(1, Ordering::SeqCst);
                        }
                        let del_val: serde_json::Value =
                            serde_json::from_slice(body_bytes).unwrap_or_default();
                        let ids: Vec<u64> = del_val["msg_ids"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(|v| v.as_u64())
                            .collect();
                        let mut guard = q.lock().unwrap();
                        let before = guard.len();
                        guard.retain(|m| !ids.contains(&m.msg_id));
                        let deleted = before.saturating_sub(guard.len());
                        ("200 OK", serde_json::json!({ "deleted": deleted }).to_string())
                    } else if let Some(req_id) = extract_id("GET /v1/pubkey/") {
                        let route = pk_routes.lock().unwrap().get(&req_id).cloned();
                        match route {
                            Some(val) => ("200 OK", val.to_string()),
                            None => ("404 Not Found", r#"{"error":"unknown sender mailbox"}"#.to_string()),
                        }
                    } else if let Some(req_id) = extract_id("POST /v1/send/") {
                        let sender_email = pk_routes
                            .lock()
                            .unwrap()
                            .get(&req_id)
                            .and_then(|v| v["sender_email"].as_str().map(str::to_string))
                            .unwrap_or_else(|| "unknown@mail.sealedbyte.com".to_string());
                        let seq = {
                            let mut guard = sends.lock().unwrap();
                            guard.push((req_id, String::from_utf8_lossy(body_bytes).into_owned()));
                            guard.len()
                        };
                        (
                            "200 OK",
                            serde_json::json!({
                                "status": "delivered",
                                "msg_id": 500 + seq,
                                "from": sender_email,
                            })
                            .to_string(),
                        )
                    } else {
                        ("404 Not Found", r#"{"error":"not found"}"#.to_string())
                    };

                    let http_resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
                        json_body.len()
                    );
                    let _ = sock.write_all(http_resp.as_bytes()).await;
                });
            }
        });

        Self {
            faults,
            addr,
            queue,
            udp_probes,
            delete_wake_once_exit_count,
            polled_mailbox_ids,
            pubkey_routes,
            recorded_sends,
            _tasks: vec![udp_task, http_task],
        }
    }

    fn enqueue(&self, msg: SealedMessage) {
        self.queue.lock().unwrap().push_back(msg);
    }
}

impl Drop for MockRelay {
    fn drop(&mut self) {
        for h in &self._tasks {
            h.abort();
        }
    }
}

fn setup_identity_at(cfg_path: &Path, mailbox_id: u64, prefix: &str) -> (String, [u8; 32]) {
    if let Some(parent) = cfg_path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let mut ident = generate_fresh_identity(prefix);
    let email = format!("{prefix}-e2e@mail.sealedbyte.com");
    ident.id = Some(mailbox_id);
    ident.email = Some(email.clone());
    ident.token = Some(format!("tok_{mailbox_id}_secret"));
    save_identity(cfg_path, &ident).unwrap();
    let pk_vec = hex::decode(&ident.pubkey_hex).unwrap();
    let pk: [u8; 32] = pk_vec.as_slice().try_into().unwrap();
    (email, pk)
}

fn setup_workspace_identity(ws_dir: &Path, mailbox_id: u64, prefix: &str) -> (String, [u8; 32]) {
    setup_identity_at(&ws_dir.join(".agpop/identity.json"), mailbox_id, prefix)
}

/// Simulates a host runtime applying `handoff.rearm` mechanically without hardcoding any flags.
fn build_rearm_command_from_handoff(
    bin: &str,
    handoff: &serde_json::Value,
    prev_cwd: &Path,
    prev_env: &BTreeMap<String, String>,
    prev_args: &[String],
) -> (Command, Vec<String>) {
    let rearm = &handoff["rearm"];
    assert_eq!(rearm["reuse_working_dir"], true);
    assert_eq!(rearm["reuse_env"], true);
    assert_eq!(rearm["reuse_args"], true);

    let drop_flag = rearm["drop_value_flag"].as_str().unwrap();
    let ensure_flag = rearm["ensure_flag"].as_str().unwrap();

    let mut next_args = Vec::with_capacity(prev_args.len() + 1);
    let mut i = 0;
    while i < prev_args.len() {
        if prev_args[i] == drop_flag {
            i += 2;
            continue;
        }
        next_args.push(prev_args[i].clone());
        i += 1;
    }
    if !next_args.iter().any(|a| a == ensure_flag) {
        next_args.push(ensure_flag.to_string());
    }

    let mut cmd = Command::new(bin);
    cmd.current_dir(prev_cwd);
    for (k, v) in prev_env {
        cmd.env(k, v);
    }
    cmd.args(&next_args);
    (cmd, next_args)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_wait_once_default_stdout_array_and_english_stderr_handoff() {
    let ws = unique_test_dir("default_handoff");
    let (rcpt_email, rcpt_pk) = setup_workspace_identity(&ws, 7001, "worker");
    let relay = MockRelay::start(7001).await;

    let sender_seed = [11u8; 32];
    relay.enqueue(make_signed_sealed_msg(
        &sender_seed,
        "boss@mail.sealedbyte.com",
        &rcpt_pk,
        &rcpt_email,
        101,
        1_760_000_001_000,
        "First Assignment",
        "Handle step A without leaking me to stderr",
    ));

    // Include `--webhook-token` to verify secrets never appear in stderr handoff notice
    let secret_tok = "super-secret-webhook-token-42";
    let ws_clone = ws.clone();
    let srv_str = relay.addr.to_string();
    let out = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_agpop"));
        clear_agpop_env(&mut cmd);
        cmd.current_dir(&ws_clone)
            .args([
                "wait",
                "--once",
                "--config",
                ".agpop/identity.json",
                "--inbox-dir",
                "./custom_inbox",
                "--webhook-token",
                secret_tok,
                "--server",
                &srv_str,
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();

    assert!(
        out.status.success(),
        "agpop wait --once failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 1. stdout remains the bare JSON array (backwards compatible)
    let stdout_str = String::from_utf8(out.stdout).unwrap();
    let msgs: Vec<CleartextMailPayload> = serde_json::from_str(stdout_str.trim()).unwrap();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].subject, "First Assignment");

    // 2. stderr emits fixed English handoff banner with actual persisted dir and reuse-invocation re-arm order
    let stderr_str = String::from_utf8(out.stderr).unwrap();
    let expected_dir = canonical_path(&ws.join("custom_inbox"));
    let expected_dir_str = expected_dir.display().to_string();
    assert!(
        stderr_str.contains(&format!(
            "[agpop local inbox handoff] Saved 1 message in this batch to `{expected_dir_str}`."
        )),
        "unexpected stderr: {stderr_str}"
    );
    assert!(stderr_str.contains("This `agpop wait --once` run has ended."));
    assert!(stderr_str.contains("first relaunch the same `agpop wait` invocation"));
    assert!(stderr_str.contains("same working directory, environment, and options/flags"));
    assert!(stderr_str.contains("BEFORE processing this batch"));
    assert!(!stderr_str.contains("First Assignment"));
    assert!(!stderr_str.contains("boss@mail.sealedbyte.com"));
    assert!(!stderr_str.contains(secret_tok));
    assert_eq!(relay.delete_wake_once_exit_count.load(Ordering::SeqCst), 1);

    let _ = fs::remove_dir_all(&ws);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_wait_once_handoff_json_and_timeout_zero_messages() {
    let ws = unique_test_dir("handoff_json_and_timeout");
    let (rcpt_email, rcpt_pk) = setup_workspace_identity(&ws, 7002, "worker");
    let relay = MockRelay::start(7002).await;

    let sender_seed = [22u8; 32];
    relay.enqueue(make_signed_sealed_msg(
        &sender_seed,
        "lead@mail.sealedbyte.com",
        &rcpt_pk,
        &rcpt_email,
        201,
        1_760_000_002_000,
        "Structured Envelope Check",
        "Body 1",
    ));
    relay.enqueue(make_signed_sealed_msg(
        &sender_seed,
        "lead@mail.sealedbyte.com",
        &rcpt_pk,
        &rcpt_email,
        202,
        1_760_000_002_500,
        "Second In Same Batch",
        "Body 2",
    ));

    let secret_tok = "top-secret-tok-999";
    let ws_clone = ws.clone();
    let srv_str = relay.addr.to_string();
    let out = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_agpop"));
        clear_agpop_env(&mut cmd);
        cmd.current_dir(&ws_clone)
            .args([
                "wait",
                "--once",
                "--handoff-json",
                "--config",
                ".agpop/identity.json",
                "--webhook-token",
                secret_tok,
                "--server",
                &srv_str,
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();

    assert!(
        out.status.success(),
        "agpop wait --once --handoff-json failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).trim().is_empty(),
        "expected empty stderr in --handoff-json mode, got: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout_raw = String::from_utf8(out.stdout).unwrap();
    assert!(
        !stdout_raw.contains(secret_tok),
        "handoff output must never echo secret token: {stdout_raw}"
    );
    let env_json: serde_json::Value = serde_json::from_str(stdout_raw.trim()).unwrap();
    assert_eq!(env_json["schema_version"], "1.0");
    assert_eq!(env_json["messages"].as_array().unwrap().len(), 2);
    assert_eq!(env_json["handoff"]["status"], "received");
    assert_eq!(env_json["handoff"]["wait_ended"], true);
    assert_eq!(env_json["handoff"]["trigger"], "wait_once");
    assert_eq!(env_json["handoff"]["saved_count"], 2);
    assert_eq!(env_json["handoff"]["rearm_first"], true);
    assert!(env_json["handoff"].get("recommended_rearm_cmd").is_none());
    assert_eq!(
        env_json["handoff"]["rearm"]["action"],
        "relaunch_wait_with_same_invocation"
    );
    assert_eq!(env_json["handoff"]["rearm"]["reuse_working_dir"], true);
    assert_eq!(env_json["handoff"]["rearm"]["reuse_env"], true);
    assert_eq!(env_json["handoff"]["rearm"]["reuse_args"], true);
    assert_eq!(env_json["handoff"]["rearm"]["drop_value_flag"], "--timeout");
    assert_eq!(env_json["handoff"]["rearm"]["ensure_flag"], "--once");
    assert_eq!(env_json["handoff"]["rearm"]["preserve_handoff_json"], true);

    let expected_dir = canonical_path(&ws.join(".agpop/inbox"));
    let reported_dir_str = env_json["handoff"]["inbox_dir"].as_str().unwrap();
    assert!(!reported_dir_str.starts_with(r"\\?\"));
    assert_eq!(canonical_path(Path::new(reported_dir_str)), expected_dir);
    let saved_files = env_json["handoff"]["saved_files"].as_array().unwrap();
    assert_eq!(saved_files.len(), 2);
    for path_val in saved_files {
        let s = path_val.as_str().unwrap();
        assert!(!s.starts_with(r"\\?\"));
        let p = PathBuf::from(s);
        assert!(p.is_absolute() && p.exists(), "missing saved file: {p:?}");
        let parsed: CleartextMailPayload =
            serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        assert!(!parsed.subject.is_empty());
    }

    // Timeout with 0 messages emits factual timeout notice on stderr and [] on stdout
    let ws_clone = ws.clone();
    let srv_str = relay.addr.to_string();
    let timeout_out = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_agpop"));
        clear_agpop_env(&mut cmd);
        cmd.current_dir(&ws_clone)
            .args([
                "wait",
                "--timeout",
                "1",
                "--config",
                ".agpop/identity.json",
                "--server",
                &srv_str,
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(timeout_out.status.success());
    assert_eq!(String::from_utf8(timeout_out.stdout).unwrap().trim(), "[]");
    let timeout_err = String::from_utf8(timeout_out.stderr).unwrap();
    assert!(
        timeout_err.contains("[agpop local inbox handoff] Saved 0 messages in this batch; `agpop wait --timeout 1` timed out"),
        "unexpected timeout stderr: {timeout_err}"
    );

    let _ = fs::remove_dir_all(&ws);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_stdout_only_host_rearms_preserving_config_dir_env_and_handoff_json() {
    let ws = unique_test_dir("stdout_only_rearm");
    // Decoy identity in default ./.agpop/identity.json; if Round 2 drops --config, it would poll 8888!
    let _decoy = setup_identity_at(&ws.join(".agpop/identity.json"), 8888, "decoy");
    let target_cfg_rel = "./alt-agent/identity.json";
    let (rcpt_email, rcpt_pk) = setup_identity_at(&ws.join(target_cfg_rel), 7004, "target");
    let relay = MockRelay::start(7004).await;
    let sender_seed = [44u8; 32];

    // Unix keeps a literal TAB directory (`\t`) to verify lossless JSON path handling;
    // Windows NTFS forbids control chars in filenames, so test spaces in path there instead.
    #[cfg(not(windows))]
    let (special_inbox_rel, expected_notice_frag, expected_rel_subpath) =
        ("./inboxes/worker\tb", "worker b", "inboxes/worker\tb");
    #[cfg(windows)]
    let (special_inbox_rel, expected_notice_frag, expected_rel_subpath) =
        ("./inboxes/worker b", "worker b", r"inboxes\worker b");

    let mut round1_env = BTreeMap::new();
    round1_env.insert("AGPOP_SERVER".to_string(), relay.addr.to_string());
    let round1_args = vec![
        "wait".to_string(),
        "--timeout".to_string(),
        "30".to_string(),
        "--handoff-json".to_string(),
        "--config".to_string(),
        target_cfg_rel.to_string(),
        "--inbox-dir".to_string(),
        special_inbox_rel.to_string(),
    ];

    // Enqueue Mail #1
    relay.enqueue(make_signed_sealed_msg(
        &sender_seed,
        "coord@mail.sealedbyte.com",
        &rcpt_pk,
        &rcpt_email,
        401,
        1_760_000_030_000,
        "Round 1 Task",
        "First message body",
    ));

    // Round 1: host only receives stdout (stderr is discarded!)
    let bin = env!("CARGO_BIN_EXE_agpop");
    let ws_r1 = ws.clone();
    let env_r1 = round1_env.clone();
    let args_r1 = round1_args.clone();
    let wait1 = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        cmd.current_dir(&ws_r1);
        for (k, v) in &env_r1 {
            cmd.env(k, v);
        }
        cmd.args(&args_r1).stderr(Stdio::null()).output().unwrap()
    })
    .await
    .unwrap();
    assert!(wait1.status.success());

    let env1: serde_json::Value =
        serde_json::from_str(String::from_utf8(wait1.stdout).unwrap().trim()).unwrap();
    assert_eq!(env1["messages"].as_array().unwrap().len(), 1);
    assert_eq!(env1["handoff"]["trigger"], "wait_timeout");
    assert_eq!(env1["handoff"]["saved_count"], 1);
    assert_eq!(env1["handoff"]["rearm"]["preserve_handoff_json"], true);

    let expected_inbox_dir = canonical_path(&ws.join(expected_rel_subpath));
    let reported_dir1 = env1["handoff"]["inbox_dir"].as_str().unwrap();
    assert!(!reported_dir1.starts_with(r"\\?\"));
    assert_eq!(canonical_path(Path::new(reported_dir1)), expected_inbox_dir);

    let saved1_str = env1["handoff"]["saved_files"][0].as_str().unwrap();
    assert!(!saved1_str.starts_with(r"\\?\"));
    let saved1 = PathBuf::from(saved1_str);
    assert!(saved1.exists(), "saved_files[0] must exist on disk: {saved1:?}");
    let disk_msg1: CleartextMailPayload =
        serde_json::from_str(&fs::read_to_string(&saved1).unwrap()).unwrap();
    assert_eq!(disk_msg1.subject, "Round 1 Task");
    #[cfg(not(windows))]
    {
        assert!(
            saved1.to_string_lossy().contains("worker\tb"),
            "saved_files[0] must preserve exact tab path: {saved1:?}"
        );
    }

    let notice1 = env1["handoff"]["notice"].as_str().unwrap();
    assert!(!notice1.contains('\t'), "notice must sanitize tab: {notice1}");
    assert!(notice1.contains(expected_notice_frag));

    // Construct Round 2 strictly from Round 1's handoff.rearm instructions (no hardcoded flags!)
    let (mut cmd2, round2_args) = build_rearm_command_from_handoff(
        bin,
        &env1["handoff"],
        &ws,
        &round1_env,
        &round1_args,
    );
    assert!(round2_args.contains(&"--once".to_string()));
    assert!(!round2_args.contains(&"--timeout".to_string()));
    assert!(round2_args.contains(&"--handoff-json".to_string()));

    let probes_before_r2 = relay.udp_probes.load(Ordering::SeqCst);
    let mut wait2 = cmd2
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    for _ in 0..40 {
        if relay.udp_probes.load(Ordering::SeqCst) > probes_before_r2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(relay.udp_probes.load(Ordering::SeqCst) > probes_before_r2);

    // Work 1 in progress while Mail #2 arrives
    let work1_done = Arc::new(AtomicBool::new(false));
    relay.enqueue(make_signed_sealed_msg(
        &sender_seed,
        "coord@mail.sealedbyte.com",
        &rcpt_pk,
        &rcpt_email,
        402,
        1_760_000_040_000,
        "Round 2 Interrupt",
        "Must land in exact same dir while work 1 active",
    ));

    let mail2_file = expected_inbox_dir.join("mail-1760000040000-id402.json");
    let mut exited_early = false;
    for _ in 0..60 {
        if !work1_done.load(Ordering::SeqCst) && mail2_file.exists() {
            if let Some(st) = wait2.try_wait().unwrap() {
                assert!(st.success());
                exited_early = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!work1_done.load(Ordering::SeqCst));
    assert!(mail2_file.exists());
    assert!(exited_early);
    work1_done.store(true, Ordering::SeqCst);

    // Round 2 still polled mailbox 7004 (never decoy 8888), wrote to same dir, and emitted structured stdout
    let wait2_out = tokio::task::spawn_blocking(move || wait2.wait_with_output().unwrap())
        .await
        .unwrap();
    let env2: serde_json::Value =
        serde_json::from_str(String::from_utf8(wait2_out.stdout).unwrap().trim()).unwrap();
    assert_eq!(env2["schema_version"], "1.0");
    assert_eq!(env2["messages"][0]["subject"], "Round 2 Interrupt");
    assert_eq!(env2["handoff"]["trigger"], "wait_once");

    let reported_dir2 = env2["handoff"]["inbox_dir"].as_str().unwrap();
    assert!(!reported_dir2.starts_with(r"\\?\"));
    assert_eq!(canonical_path(Path::new(reported_dir2)), expected_inbox_dir);

    let saved2_str = env2["handoff"]["saved_files"][0].as_str().unwrap();
    assert!(!saved2_str.starts_with(r"\\?\"));
    let saved2 = PathBuf::from(saved2_str);
    assert_eq!(canonical_path(&saved2), canonical_path(&mail2_file));
    let disk_msg2: CleartextMailPayload =
        serde_json::from_str(&fs::read_to_string(&saved2).unwrap()).unwrap();
    assert_eq!(disk_msg2.subject, "Round 2 Interrupt");

    let polled = relay.polled_mailbox_ids.lock().unwrap().clone();
    assert!(polled.iter().all(|&id| id == 7004) && polled.len() >= 2);

    let _ = fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn test_exec_hook_explicit_config_reply_accept_with_default_mailbox_a_present() {
    let ws = unique_test_dir("exec_hook_explicit_config_reply");

    // Workspace default mailbox A (id = 7101) at <ws>/.agpop/identity.json
    let (email_a, pk_a) = setup_workspace_identity(&ws, 7101, "agent-a");
    let ident_a: agentpop::client::LocalIdentity =
        serde_json::from_str(&fs::read_to_string(ws.join(".agpop/identity.json")).unwrap()).unwrap();
    let seed_a: [u8; 32] = hex::decode(&ident_a.privkey_hex)
        .unwrap()
        .as_slice()
        .try_into()
        .unwrap();
    let sk_a: [u8; 32] = seed_a;

    // Explicit non-default mailbox B (id = 7102) at <ws>/b/identity.json
    let cfg_b = ws.join("b/identity.json");
    let (email_b, pk_b) = setup_identity_at(&cfg_b, 7102, "agent-b");

    // Owner mailbox for auto-CC verification
    let owner_ident = generate_fresh_identity("owner-e2e");
    let sk_owner: [u8; 32] = hex::decode(&owner_ident.privkey_hex)
        .unwrap()
        .as_slice()
        .try_into()
        .unwrap();
    let owner_email = "owner-e2e@mail.sealedbyte.com";

    let relay = MockRelay::start(7102).await;
    relay.pubkey_routes.lock().unwrap().insert(
        7102,
        serde_json::json!({
            "pubkey": hex::encode(pk_a),
            "sender_email": email_b,
            "to": email_a,
            "max_msg_bytes": 65536,
            "cc_owner": {
                "mailbox_id": 12,
                "email": owner_email,
                "pubkey": owner_ident.pubkey_hex,
                "can_accept_cc": true,
            }
        }),
    );

    // Enqueue signed v3 task message from A -> B with logical `message_id` and clock-skewed server timestamp
    let orig_mid = generate_logical_message_id();
    let signed_ts = 1_760_000_050_000u64;
    let server_ts = signed_ts + 5_000;
    let mut clear = CleartextMailPayload {
        from: email_a.clone(),
        to: email_b.clone(),
        subject: "Task via explicit config".to_string(),
        text: "Please handle PR #99".to_string(),
        received_at_ms: signed_ts,
        message_id: Some(orig_mid.clone()),
        ..Default::default()
    };
    sign_cleartext_mail(&seed_a, &mut clear);
    let mut pt = serde_json::to_vec(&clear).unwrap();
    let (eph, nonce, ct) = seal_and_zeroize(&pk_b, &mut pt, &email_a).unwrap();
    let sealed: SealedMessage = serde_json::from_value(serde_json::json!({
        "msg_id": 701,
        "received_at_ms": server_ts,
        "expires_at_ms": server_ts + 3_600_000,
        "ephemeral_pubkey": eph,
        "nonce": nonce,
        "ciphertext_b64": ct,
        "verified_from": email_a,
    }))
    .unwrap();
    relay.enqueue(sealed);

    let decoy_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let decoy_addr = decoy_tcp.local_addr().unwrap();
    let decoy_hits = Arc::new(AtomicUsize::new(0));
    let decoy_hits_bg = decoy_hits.clone();
    let decoy_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = decoy_tcp.accept().await {
            decoy_hits_bg.fetch_add(1, Ordering::SeqCst);
            let _ = sock
                .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    });

    let bin = env!("CARGO_BIN_EXE_agpop");
    let srv_str = relay.addr.to_string();
    #[cfg(not(windows))]
    let hook_cmd = format!(
        "'{}' reply \"$AGPOP_FILE\" --accept --body \"B accepted via hook\"",
        bin.replace('\'', "'\\''")
    );
    #[cfg(windows)]
    let hook_cmd = format!(
        "\"{bin}\" reply \"%AGPOP_FILE%\" --accept --body \"B accepted via hook\""
    );

    let srv_clone = srv_str.clone();
    let decoy_str = decoy_addr.to_string();
    let ws_clone = ws.clone();
    let cfg_b_clone = cfg_b.clone();
    let out = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .current_dir(&ws_clone)
            .env("AGPOP_SERVER", &decoy_str)
            .env_remove("AGPOP_CONFIG")
            .env_remove("AGPOP_INBOX_DIR")
            .args([
                "wait",
                "--once",
                "--server",
                &srv_clone,
                "--config",
                cfg_b_clone.to_str().unwrap(),
                "--exec",
                &hook_cmd,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap()
    })
    .await
    .unwrap();

    assert!(
        out.status.success(),
        "agpop wait --config B --exec 'agpop reply --accept' failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        decoy_hits.load(Ordering::SeqCst),
        0,
        "decoy AGPOP_SERVER must receive zero requests when parent selects --server"
    );
    decoy_task.abort();

    // Default mailbox A (7101) was never polled or used to send
    let polled = relay.polled_mailbox_ids.lock().unwrap().clone();
    assert!(!polled.is_empty() && polled.iter().all(|&id| id == 7102));

    let sends = relay.recorded_sends.lock().unwrap().clone();
    assert_eq!(sends.len(), 2, "expected primary reply + owner CC copy");
    assert!(sends.iter().all(|(id, _)| *id == 7102));

    let unseal_sent = |sk: &[u8; 32], body_json: &str| {
        let v: serde_json::Value = serde_json::from_str(body_json).unwrap();
        let env: SealedMessage = serde_json::from_value(serde_json::json!({
            "msg_id": 801,
            "received_at_ms": server_ts + 1_000,
            "expires_at_ms": server_ts + 3_600_000,
            "ephemeral_pubkey": v["ephemeral_pubkey"].as_str().unwrap(),
            "nonce": v["nonce"].as_str().unwrap(),
            "ciphertext_b64": v["ciphertext_b64"].as_str().unwrap(),
            "verified_from": email_b,
        }))
        .unwrap();
        unseal_message(sk, &env).unwrap()
    };

    let primary = unseal_sent(&sk_a, &sends[0].1);
    let cc_copy = unseal_sent(&sk_owner, &sends[1].1);
    assert_eq!(primary.from, email_b);
    assert_eq!(primary.to, email_a);
    assert_eq!(primary.text, "B accepted via hook");
    assert_eq!(primary.in_reply_to.as_deref(), Some(orig_mid.as_str()));
    assert_eq!(primary.receipt.as_deref(), Some("accepted"));
    assert_eq!(cc_copy.message_id, primary.message_id);
    assert_eq!(cc_copy.in_reply_to.as_deref(), Some(orig_mid.as_str()));
    assert_eq!(cc_copy.receipt.as_deref(), Some("accepted"));
    assert_eq!(cc_copy.cc_to.as_deref(), Some(email_a.as_str()));
    assert_eq!(cc_copy.text, "B accepted via hook");

    let _ = fs::remove_dir_all(&ws);
}

fn clear_agpop_env(cmd: &mut Command) {
    for k in [
        "AGPOP_HOME",
        "AGPOP_PROFILE",
        "AGPOP_DAEMON_READY_FILE",
        "AGPOP_CONFIG",
        "AGPOP_IDENTITY",
        "AGPOP_INBOX_DIR",
        "AGPOP_SERVER",
        "AGPOP_HOST_LABEL",
        "AGPOP_TRUSTED_ROOTS",
        "AGPOP_WEBHOOK_URL",
        "AGPOP_WEBHOOK_TOKEN",
        "AGPOP_ON_MAIL",
        "AGPOP_INSECURE_HTTP",
        "AGPOP_WAIT_MAX_IDLE_SECS",
    ] {
        cmd.env_remove(k);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_redline_one_shared_root_legacy_identity_cannot_poll_worker_standard_inbox() {
    let ws = unique_test_dir("redline_one");
    let shared_root = ws.join("shared_root");
    let worker_ws = ws.join("worker");
    fs::create_dir_all(shared_root.join(".agpop")).unwrap();
    fs::create_dir_all(worker_ws.join(".agpop")).unwrap();

    // Legacy rootbot identity (missing key_id & ed25519_pubkey_hex) in CWD
    let rootbot_cfg = shared_root.join(".agpop/identity.json");
    let mut rootbot = generate_fresh_identity("rootbot");
    rootbot.id = Some(7201);
    rootbot.email = Some("rootbot-c3d4@mail.sealedbyte.com".to_string());
    rootbot.token = Some("tok_rootbot".to_string());
    rootbot.key_id = None;
    rootbot.ed25519_pubkey_hex = None;
    save_identity(&rootbot_cfg, &rootbot).unwrap();
    let rootbot_bytes_before = fs::read(&rootbot_cfg).unwrap();

    // Target worker identity + standard inbox path
    let worker_cfg = worker_ws.join(".agpop/identity.json");
    let mut worker = generate_fresh_identity("worker");
    worker.id = Some(7202);
    worker.email = Some("worker-a1b2@mail.sealedbyte.com".to_string());
    worker.token = Some("tok_worker".to_string());
    save_identity(&worker_cfg, &worker).unwrap();
    let worker_inbox = worker_ws.join(".agpop/inbox");

    let relay = MockRelay::start(7201).await;
    let bin = env!("CARGO_BIN_EXE_agpop");
    let srv_str = relay.addr.to_string();

    for mode in ["missing", "empty", "non_empty"] {
        if mode == "empty" {
            fs::create_dir_all(&worker_inbox).unwrap();
        } else if mode == "non_empty" {
            fs::create_dir_all(&worker_inbox).unwrap();
            fs::write(worker_inbox.join("mail-1-id1.json"), b"{}").unwrap();
        }

        let sr = shared_root.clone();
        let w_in = worker_inbox.clone();
        let s = srv_str.clone();
        let bare_out = tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(bin);
            clear_agpop_env(&mut cmd);
            cmd.current_dir(&sr)
                .args([
                    "wait",
                    "--once",
                    "--inbox-dir",
                    w_in.to_str().unwrap(),
                    "--server",
                    &s,
                ])
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(!bare_out.status.success(), "bare mode={mode} must fail closed");
        assert!(bare_out.stdout.is_empty());
        let bare_stderr = String::from_utf8_lossy(&bare_out.stderr);
        assert!(
            bare_stderr.contains("no mailbox identity selected"),
            "bare stderr={bare_stderr}"
        );

        let sr = shared_root.clone();
        let rc = rootbot_cfg.clone();
        let w_in = worker_inbox.clone();
        let s = srv_str.clone();
        let out = tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(bin);
            clear_agpop_env(&mut cmd);
            cmd.current_dir(&sr)
                .args([
                    "wait",
                    "--once",
                    "--config",
                    rc.to_str().unwrap(),
                    "--inbox-dir",
                    w_in.to_str().unwrap(),
                    "--server",
                    &s,
                ])
                .output()
                .unwrap()
        })
        .await
        .unwrap();

        assert!(!out.status.success(), "mode={mode} must fail before polling");
        assert!(out.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("worker-a1b2@mail.sealedbyte.com"), "stderr={stderr}");
        assert_eq!(fs::read(&rootbot_cfg).unwrap(), rootbot_bytes_before);
        if mode == "missing" {
            assert!(!worker_inbox.exists());
        } else {
            assert!(!worker_inbox.join(INBOX_OWNER_FILE).exists());
        }
        assert_eq!(relay.udp_probes.load(Ordering::SeqCst), 0);
        assert!(relay.polled_mailbox_ids.lock().unwrap().is_empty());
    }

    let _ = fs::remove_dir_all(&ws);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_redline_two_host_bound_identity_works_and_blocks_wrong_config_or_identity() {
    let ws = unique_test_dir("redline_two");
    let shared_root = ws.join("shared_root");
    let unrelated = ws.join("unrelated_cwd");
    fs::create_dir_all(&unrelated).unwrap();
    let rootbot_cfg = shared_root.join(".agpop/identity.json");
    let _ = setup_identity_at(&rootbot_cfg, 7211, "rootbot");

    let worker_cfg = ws.join("worker/.agpop/identity.json");
    let mut worker = generate_fresh_identity("worker");
    let worker_email = "worker-a1b2@mail.sealedbyte.com".to_string();
    let worker_pk_vec = hex::decode(&worker.pubkey_hex).unwrap();
    let worker_pk: [u8; 32] = worker_pk_vec.as_slice().try_into().unwrap();
    worker.id = Some(7212);
    worker.email = Some(worker_email.clone());
    worker.token = Some("tok_worker_7212".to_string());
    save_identity(&worker_cfg, &worker).unwrap();

    let peer_ident = generate_fresh_identity("peer");
    let relay = MockRelay::start(7212).await;
    relay.pubkey_routes.lock().unwrap().insert(
        7212,
        serde_json::json!({
            "pubkey": peer_ident.pubkey_hex,
            "sender_email": worker_email,
            "to": "peer-e2e@mail.sealedbyte.com",
            "max_msg_bytes": 65536,
        }),
    );
    relay.enqueue(make_signed_sealed_msg(
        &[55u8; 32],
        "coord@mail.sealedbyte.com",
        &worker_pk,
        &worker_email,
        721201,
        1_760_000_070_000,
        "Bound Worker Mail",
        "Delivered to Worker",
    ));

    let bin = env!("CARGO_BIN_EXE_agpop");
    let srv_str = relay.addr.to_string();

    // 1. From unrelated CWD with AGPOP_CONFIG + AGPOP_IDENTITY, wait & send succeed
    let u = unrelated.clone();
    let wcfg = worker_cfg.clone();
    let we = worker_email.clone();
    let s = srv_str.clone();
    let wait_out = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.current_dir(&u)
            .env("AGPOP_CONFIG", &wcfg)
            .env("AGPOP_IDENTITY", &we)
            .args(["wait", "--once", "--server", &s])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        wait_out.status.success(),
        "bound wait failed: {}",
        String::from_utf8_lossy(&wait_out.stderr)
    );
    assert!(String::from_utf8_lossy(&wait_out.stderr).contains(&format!("[agpop] identity={worker_email}")));
    assert!(ws.join("worker/.agpop/inbox/mail-1760000070000-id721201.json").is_file());

    let u = unrelated.clone();
    let wcfg = worker_cfg.clone();
    let we = worker_email.clone();
    let s = srv_str.clone();
    let send_out = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.current_dir(&u)
            .env("AGPOP_CONFIG", &wcfg)
            .env("AGPOP_IDENTITY", &we)
            .args([
                "send",
                "--to",
                "peer-e2e@mail.sealedbyte.com",
                "--subject",
                "From Worker",
                "--body",
                "Verified Worker send",
                "--server",
                &s,
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        send_out.status.success(),
        "bound send failed: {}",
        String::from_utf8_lossy(&send_out.stderr)
    );
    assert!(relay.recorded_sends.lock().unwrap().iter().all(|(id, _)| *id == 7212));

    let probes_before = relay.udp_probes.load(Ordering::SeqCst);
    let polls_before = relay.polled_mailbox_ids.lock().unwrap().len();
    let sends_before = relay.recorded_sends.lock().unwrap().len();

    // 2. Explicit wrong --config or wrong --identity or short AGPOP_IDENTITY must fail with 0 relay traffic
    for (extra_args, env_identity) in [
        (vec!["--config", rootbot_cfg.to_str().unwrap()], worker_email.as_str()),
        (vec!["--identity", "rootbot-e2e"], worker_email.as_str()),
        (vec![], "worker-a1b2"),
    ] {
        let u = unrelated.clone();
        let wcfg = worker_cfg.clone();
        let s = srv_str.clone();
        let env_id = env_identity.to_string();
        let ea: Vec<String> = extra_args.into_iter().map(String::from).collect();
        let ea_log = ea.clone();
        let fail_out = tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(bin);
            clear_agpop_env(&mut cmd);
            cmd.current_dir(&u)
                .env("AGPOP_CONFIG", &wcfg)
                .env("AGPOP_IDENTITY", &env_id)
                .args(["wait", "--once", "--server", &s])
                .args(&ea)
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(!fail_out.status.success(), "expected failure for {:?} env={env_identity}", ea_log);
    }
    assert_eq!(relay.udp_probes.load(Ordering::SeqCst), probes_before);
    assert_eq!(relay.polled_mailbox_ids.lock().unwrap().len(), polls_before);
    assert_eq!(relay.recorded_sends.lock().unwrap().len(), sends_before);

    let _ = fs::remove_dir_all(&ws);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_concurrent_custom_inbox_binding_atomic_and_nonempty_unowned_rejected() {
    let ws = unique_test_dir("concurrent_bind");
    let cfg_a = ws.join("a/.agpop/identity.json");
    let cfg_b = ws.join("b/.agpop/identity.json");
    let (email_a, _) = setup_identity_at(&cfg_a, 7221, "alpha");
    let (email_b, _) = setup_identity_at(&cfg_b, 7222, "beta");

    let relay = MockRelay::start(7221).await;
    let bin = env!("CARGO_BIN_EXE_agpop");
    let srv_str = relay.addr.to_string();

    // 1. A and B race to bind the same empty custom inbox dir -> only one owner, loser never hits relay
    let shared_custom = ws.join("shared_custom_inbox");
    fs::create_dir_all(&shared_custom).unwrap();
    let spawn_race = |cfg: PathBuf, id_str: String, inb: PathBuf, srv: String| {
        tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(bin);
            clear_agpop_env(&mut cmd);
            cmd.current_dir(cfg.parent().unwrap().parent().unwrap())
                .args([
                    "wait",
                    "--timeout",
                    "1",
                    "--config",
                    cfg.to_str().unwrap(),
                    "--identity",
                    &id_str,
                    "--inbox-dir",
                    inb.to_str().unwrap(),
                    "--server",
                    &srv,
                ])
                .output()
                .unwrap()
        })
    };
    let (out_a, out_b) = tokio::join!(
        spawn_race(cfg_a.clone(), email_a.clone(), shared_custom.clone(), srv_str.clone()),
        spawn_race(cfg_b.clone(), email_b.clone(), shared_custom.clone(), srv_str.clone()),
    );
    let out_a = out_a.unwrap();
    let out_b = out_b.unwrap();
    assert_ne!(
        out_a.status.success(),
        out_b.status.success(),
        "exactly one racer must succeed: a={} b={}",
        out_a.status.success(),
        out_b.status.success()
    );
    let raw_owner = fs::read_to_string(shared_custom.join(INBOX_OWNER_FILE)).unwrap();
    let owner: InboxOwnerRecord = serde_json::from_str(&raw_owner).unwrap();
    assert!(owner.mailbox_id == 7221 || owner.mailbox_id == 7222);
    let loser_id = if owner.mailbox_id == 7221 { 7222 } else { 7221 };
    assert!(!relay.polled_mailbox_ids.lock().unwrap().contains(&loser_id));

    // 2. Concurrent waits for the SAME identity A enforce single-consumer exclusion (1 wins,
    //    1 rejected), and sequential reuse immediately succeeds cleanly.
    let same_custom = ws.join("same_identity_custom");
    let (same1, same2) = tokio::join!(
        spawn_race(cfg_a.clone(), email_a.clone(), same_custom.clone(), srv_str.clone()),
        spawn_race(cfg_a.clone(), email_a.clone(), same_custom.clone(), srv_str.clone()),
    );
    let same1 = same1.unwrap();
    let same2 = same2.unwrap();
    assert_ne!(
        same1.status.success(),
        same2.status.success(),
        "concurrent waits on same mailbox must allow only 1 consumer: same1={} same2={}",
        same1.status.success(),
        same2.status.success()
    );
    let loser_out = if same1.status.success() { &same2 } else { &same1 };
    let loser_err = String::from_utf8_lossy(&loser_out.stderr);
    assert!(
        loser_err.contains("another receiver is already active"),
        "expected consumer-lock conflict on second concurrent same-identity wait, got: {loser_err}"
    );
    let same3 = spawn_race(cfg_a.clone(), email_a.clone(), same_custom.clone(), srv_str.clone())
        .await
        .unwrap();
    assert!(
        same3.status.success(),
        "sequential same-identity reuse on custom inbox must succeed: {}",
        String::from_utf8_lossy(&same3.stderr)
    );

    // 3. Non-empty unowned directory is rejected without writing .inbox-owner
    let unowned = ws.join("unowned_nonempty");
    fs::create_dir_all(&unowned).unwrap();
    fs::write(unowned.join("existing.txt"), b"keep me").unwrap();
    let unowned_out = spawn_race(cfg_a, email_a, unowned.clone(), srv_str).await.unwrap();
    assert!(!unowned_out.status.success());
    assert!(String::from_utf8_lossy(&unowned_out.stderr).contains("non-empty"));
    assert!(!unowned.join(INBOX_OWNER_FILE).exists());

    let _ = fs::remove_dir_all(&ws);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_real_rearm_from_relaunch_argv_with_spaces_wrong_cwd_and_token_redaction() {
    let ws = unique_test_dir("relaunch_argv_spaces");
    let wrong_cwd = ws.join("wrong cwd");
    fs::create_dir_all(&wrong_cwd).unwrap();
    let decoy_cfg = wrong_cwd.join(".agpop/identity.json");
    let _decoy = setup_identity_at(&decoy_cfg, 7231, "rootbot");
    let decoy_inbox = wrong_cwd.join(".agpop/inbox");

    let cfg_with_spaces = ws.join("worker config dir/.agpop/identity.json");
    let (target_email, target_pk) = setup_identity_at(&cfg_with_spaces, 7232, "worker");
    let inbox_with_spaces = ws.join("custom inbox dir/worker box");

    let decoy_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let decoy_srv_addr = decoy_tcp.local_addr().unwrap();
    let decoy_srv_hits = Arc::new(AtomicUsize::new(0));
    let decoy_hits_bg = decoy_srv_hits.clone();
    let decoy_srv_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = decoy_tcp.accept().await {
            decoy_hits_bg.fetch_add(1, Ordering::SeqCst);
            let _ = sock
                .write_all(b"HTTP/1.1 500 Decoy\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    });

    let relay = MockRelay::start(7232).await;
    relay.enqueue(make_signed_sealed_msg(
        &[66u8; 32],
        "coord@mail.sealedbyte.com",
        &target_pk,
        &target_email,
        723201,
        1_760_000_080_000,
        "Round 1 Spaced",
        "First message",
    ));

    let bin = env!("CARGO_BIN_EXE_agpop");
    let srv_str = relay.addr.to_string();

    // Round 1 from wrong CWD with spaced --config and --inbox-dir
    let wc1 = wrong_cwd.clone();
    let cfg1 = cfg_with_spaces.clone();
    let inb1 = inbox_with_spaces.clone();
    let s1 = srv_str.clone();
    let r1 = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.current_dir(&wc1)
            .args([
                "wait",
                "--timeout",
                "30",
                "--handoff-json",
                "--config",
                cfg1.to_str().unwrap(),
                "--inbox-dir",
                inb1.to_str().unwrap(),
                "--server",
                &s1,
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(r1.status.success(), "r1 stderr: {}", String::from_utf8_lossy(&r1.stderr));
    assert!(String::from_utf8_lossy(&r1.stderr).trim().is_empty());

    let env1: serde_json::Value =
        serde_json::from_str(String::from_utf8(r1.stdout).unwrap().trim()).unwrap();
    assert_eq!(env1["handoff"]["email"], target_email);
    assert_eq!(env1["handoff"]["config_source"], "flag");
    assert_eq!(env1["handoff"]["rearm"]["requires_host_invocation"], false);
    let relaunch_argv: Vec<String> = env1["handoff"]["rearm"]["relaunch_argv"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(relaunch_argv.contains(&"--once".to_string()));
    assert!(relaunch_argv.contains(&"--server".to_string()));
    assert!(relaunch_argv.contains(&target_email));

    // Conflicting AGPOP_CONFIG alongside relaunch_argv (--config worker) must fail closed
    let wc_conflict = wrong_cwd.clone();
    let argv_conflict = relaunch_argv.clone();
    let d_cfg_conflict = decoy_cfg.clone();
    let r_conflict = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.current_dir(&wc_conflict)
            .env("AGPOP_CONFIG", &d_cfg_conflict)
            .args(&argv_conflict)
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(!r_conflict.status.success());
    assert!(
        String::from_utf8_lossy(&r_conflict.stderr).contains("config selector conflict"),
        "expected conflict error, got: {}",
        String::from_utf8_lossy(&r_conflict.stderr)
    );

    // Enqueue Round 2 mail and relaunch via relaunch_argv WHILE conflicting AGPOP_SERVER / AGPOP_INBOX_DIR
    // and matching AGPOP_CONFIG remain set from the wrong CWD!
    relay.enqueue(make_signed_sealed_msg(
        &[66u8; 32],
        "coord@mail.sealedbyte.com",
        &target_pk,
        &target_email,
        723202,
        1_760_000_090_000,
        "Round 2 Spaced",
        "Second message",
    ));
    let wc2 = wrong_cwd.clone();
    let argv2 = relaunch_argv.clone();
    let d_srv = decoy_srv_addr.to_string();
    let m_cfg = cfg_with_spaces.clone();
    let d_inb = decoy_inbox.clone();
    let r2 = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.current_dir(&wc2)
            .env("AGPOP_SERVER", &d_srv)
            .env("AGPOP_CONFIG", &m_cfg)
            .env("AGPOP_INBOX_DIR", &d_inb)
            .args(&argv2)
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    decoy_srv_task.abort();
    assert!(r2.status.success(), "r2 stderr: {}", String::from_utf8_lossy(&r2.stderr));
    assert!(String::from_utf8_lossy(&r2.stderr).trim().is_empty());
    assert_eq!(decoy_srv_hits.load(Ordering::SeqCst), 0);
    let env2: serde_json::Value =
        serde_json::from_str(String::from_utf8(r2.stdout).unwrap().trim()).unwrap();
    assert_eq!(env2["messages"][0]["subject"], "Round 2 Spaced");
    assert!(inbox_with_spaces.join("mail-1760000090000-id723202.json").is_file());
    assert!(relay.polled_mailbox_ids.lock().unwrap().iter().all(|&id| id == 7232));

    // With secret webhook token: requires_host_invocation=true, no relaunch_argv, token never echoed
    let wh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wh_addr = wh_listener.local_addr().unwrap();
    let wh_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = wh_listener.accept().await {
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    });
    relay.enqueue(make_signed_sealed_msg(
        &[66u8; 32],
        "coord@mail.sealedbyte.com",
        &target_pk,
        &target_email,
        723203,
        1_760_000_100_000,
        "Secret Hook Mail",
        "Body",
    ));
    let secret_tok = "tok_super_secret_rearm_999";
    let wc3 = wrong_cwd.clone();
    let cfg3 = cfg_with_spaces.clone();
    let s3 = srv_str.clone();
    let wh_url = format!("http://{wh_addr}/wake");
    let r3 = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.current_dir(&wc3)
            .args([
                "wait",
                "--once",
                "--handoff-json",
                "--config",
                cfg3.to_str().unwrap(),
                "--webhook-url",
                &wh_url,
                "--webhook-token",
                secret_tok,
                "--server",
                &s3,
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    wh_task.abort();
    assert!(r3.status.success());
    let r3_out = String::from_utf8(r3.stdout).unwrap();
    let r3_err = String::from_utf8(r3.stderr).unwrap();
    assert!(r3_err.trim().is_empty(), "expected empty stderr, got: {r3_err}");
    assert!(!r3_out.contains(secret_tok));
    let env3: serde_json::Value = serde_json::from_str(r3_out.trim()).unwrap();
    assert_eq!(env3["handoff"]["rearm"]["requires_host_invocation"], true);
    assert!(env3["handoff"]["rearm"].get("relaunch_argv").is_none());

    let _ = fs::remove_dir_all(&ws);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_same_dir_daemon_status_stop_isolation_and_symlink_dotdot_config() {
    let ws = unique_test_dir("daemon_iso_and_symlink");
    let shared_dir = ws.join("shared");
    fs::create_dir_all(&shared_dir).unwrap();
    let cfg_a = shared_dir.join("a.json");
    let cfg_b = shared_dir.join("b.json");
    let (email_a, _) = setup_identity_at(&cfg_a, 7241, "alpha");
    let (email_b, _) = setup_identity_at(&cfg_b, 7242, "beta");

    let relay = MockRelay::start(7241).await;
    let bin = env!("CARGO_BIN_EXE_agpop");
    let srv_str = relay.addr.to_string();

    // 1. Start daemon for A in `shared`
    let ca = cfg_a.clone();
    let s1 = srv_str.clone();
    let start_a = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.args([
            "daemon",
            "start",
            "--config",
            ca.to_str().unwrap(),
            "--sink-only",
            "--server",
            &s1,
        ])
        .output()
        .unwrap()
    })
    .await
    .unwrap();
    assert!(start_a.status.success(), "start_a: {}", String::from_utf8_lossy(&start_a.stderr));
    let start_json: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&start_a.stdout).trim()).unwrap();
    assert_eq!(start_json["status"], "started");
    assert_eq!(start_json["email"], email_a);
    let pid_a = start_json["pid"].as_u64().unwrap() as u32;

    // 2. Check status & stop for B in the SAME directory: must report stopped / not_running and NOT touch A!
    let cb = cfg_b.clone();
    let status_b = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.args(["daemon", "status", "--config", cb.to_str().unwrap()])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(status_b.status.success());
    let sb_json: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&status_b.stdout).trim()).unwrap();
    assert_eq!(sb_json["status"], "stopped");

    let cb2 = cfg_b.clone();
    let eb2 = email_b.clone();
    let stop_b = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.args([
            "daemon",
            "stop",
            "--config",
            cb2.to_str().unwrap(),
            "--identity",
            &eb2,
        ])
        .output()
        .unwrap()
    })
    .await
    .unwrap();
    assert!(stop_b.status.success());
    let stop_b_json: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&stop_b.stdout).trim()).unwrap();
    assert_eq!(stop_b_json["status"], "not_running");

    // 3. Verify A is STILL running cleanly under same PID, then cleanly stop A
    let ca2 = cfg_a.clone();
    let status_a = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.args(["daemon", "status", "--config", ca2.to_str().unwrap()])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(status_a.status.success());
    let sa_json: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&status_a.stdout).trim()).unwrap();
    assert_eq!(sa_json["status"], "running");
    assert_eq!(sa_json["pid"], pid_a);
    assert_eq!(sa_json["email"], email_a);

    let ca3 = cfg_a.clone();
    let stop_a = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.args(["daemon", "stop", "--config", ca3.to_str().unwrap()])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(stop_a.status.success());
    let stop_a_json: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&stop_a.stdout).trim()).unwrap();
    assert_eq!(stop_a_json["status"], "stopped");
    assert_eq!(stop_a_json["pid"], pid_a);

    // 4. Symlink + `..` E2E: CLI must open the exact OS-resolved file, never a lexical decoy
    #[cfg(unix)]
    {
        let real_a = ws.join("os_path/real/a");
        let real_other = ws.join("os_path/real/other");
        let top_dir = ws.join("os_path/top");
        let decoy_other = top_dir.join("other");
        fs::create_dir_all(&real_a).unwrap();
        fs::create_dir_all(&real_other).unwrap();
        fs::create_dir_all(&decoy_other).unwrap();
        let (real_other_email, _) = setup_identity_at(&real_other.join("identity.json"), 7243, "realother");
        let _decoy = setup_identity_at(&decoy_other.join("identity.json"), 7244, "decoy");
        let link = top_dir.join("link");
        std::os::unix::fs::symlink(&real_a, &link).unwrap();

        let symlink_dotdot_cfg = link.join("../other/identity.json");
        let os_opened: agentpop::client::LocalIdentity =
            serde_json::from_str(&fs::read_to_string(&symlink_dotdot_cfg).unwrap()).unwrap();
        assert_eq!(os_opened.email.as_deref(), Some(real_other_email.as_str()));

        let status_sym = tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(bin);
            clear_agpop_env(&mut cmd);
            cmd.args(["status", "--config", symlink_dotdot_cfg.to_str().unwrap()])
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(status_sym.status.success(), "status_sym: {}", String::from_utf8_lossy(&status_sym.stderr));
        let sym_json: serde_json::Value =
            serde_json::from_str(String::from_utf8_lossy(&status_sym.stdout).trim()).unwrap();
        assert_eq!(sym_json["email"], real_other_email);
    }

    let _ = fs::remove_dir_all(&ws);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_unverified_daemon_pid_refused_without_killing_and_leaving_pid_files_untouched() {
    let ws = unique_test_dir("unverified_daemon_pid");
    let cfg = ws.join(".agpop/identity.json");
    let (email, _) = setup_identity_at(&cfg, 7251, "guard");
    let canon_cfg = resolve_absolute_path(&cfg);
    let bin = env!("CARGO_BIN_EXE_agpop");

    // Spawn an innocent non-agpop child process with misleading daemon-like command-line text
    // that MUST NEVER be killed on any OS.
    #[cfg(unix)]
    let mut innocent = Command::new("sh")
        .args([
            "-c",
            "sleep 120",
            "agpop",
            "wait",
            "--forever",
            "--config",
            canon_cfg.to_str().unwrap(),
            "--identity",
            &email,
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    #[cfg(windows)]
    let mut innocent = Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!(
                "Start-Sleep -Seconds 120 # agpop wait --forever --config \"{}\" --identity {}",
                canon_cfg.display(),
                email
            ),
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let innocent_pid = innocent.id();

    // Case A: legacy bare integer `daemon.pid`
    let legacy_pid_path = ws.join(".agpop/daemon.pid");
    fs::write(&legacy_pid_path, innocent_pid.to_string()).unwrap();

    for act in ["status", "stop", "start"] {
        let c = cfg.clone();
        let out = tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(bin);
            clear_agpop_env(&mut cmd);
            let mut argv = vec!["daemon", act, "--config", c.to_str().unwrap()];
            if act == "start" {
                argv.push("--sink-only");
            }
            cmd.args(&argv).output().unwrap()
        })
        .await
        .unwrap();
        assert!(!out.status.success(), "legacy bare daemon.pid must fail for {act}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("manually"), "expected manual inspection hint for {act}: {err}");
        assert!(innocent.try_wait().unwrap().is_none(), "innocent pid killed on legacy {act}!");
        assert!(legacy_pid_path.exists(), "legacy daemon.pid deleted on {act}!");
    }
    let _ = fs::remove_file(&legacy_pid_path);

    // Case B: valid JSON DaemonPidRecord pointing to a reused non-agpop PID
    let tag = &sha256_hex(format!("{email}\0{}", 7251u64).as_bytes())[..16];
    let typed_pid_path = ws.join(format!(".agpop/daemon-{tag}.pid"));
    let rec = serde_json::json!({
        "pid": innocent_pid,
        "email": email,
        "mailbox_id": 7251u64,
        "config_path": canon_cfg.to_string_lossy(),
    });
    fs::write(&typed_pid_path, serde_json::to_vec(&rec).unwrap()).unwrap();

    for act in ["status", "stop", "start"] {
        let c = cfg.clone();
        let out = tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(bin);
            clear_agpop_env(&mut cmd);
            let mut argv = vec!["daemon", act, "--config", c.to_str().unwrap()];
            if act == "start" {
                argv.push("--sink-only");
            }
            cmd.args(&argv).output().unwrap()
        })
        .await
        .unwrap();
        assert!(!out.status.success(), "reused pid in JSON record must fail for {act}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("manual"), "expected manual inspection hint for {act}: {err}");
        assert!(innocent.try_wait().unwrap().is_none(), "innocent pid killed on typed {act}!");
        assert!(typed_pid_path.exists(), "daemon-{tag}.pid deleted on {act}!");
    }

    let _ = innocent.kill();
    let _ = innocent.wait();
    let _ = fs::remove_dir_all(&ws);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_default_inbox_relaunch_argv_stays_pinned_under_conflicting_agpop_inbox_dir() {
    let ws = unique_test_dir("default_inbox_relaunch");
    let worker_ws = ws.join("worker");
    let decoy_ws = ws.join("decoy");
    let worker_cfg = worker_ws.join(".agpop/identity.json");
    let decoy_cfg = decoy_ws.join(".agpop/identity.json");
    let (worker_email, worker_pk) = setup_identity_at(&worker_cfg, 7261, "worker");
    let _ = setup_identity_at(&decoy_cfg, 7262, "decoy");
    let default_inbox = resolve_absolute_path(&worker_ws.join(".agpop/inbox"));
    let other_empty_inbox = ws.join("other_empty_inbox");

    let relay = MockRelay::start(7261).await;
    relay.enqueue(make_signed_sealed_msg(
        &[77u8; 32],
        "coord@mail.sealedbyte.com",
        &worker_pk,
        &worker_email,
        726101,
        1_760_000_110_000,
        "Default Inbox R1",
        "Msg 1",
    ));

    let bin = env!("CARGO_BIN_EXE_agpop");
    let srv_str = relay.addr.to_string();

    // Round 1 uses default inbox (NO --inbox-dir passed)
    let wc1 = worker_cfg.clone();
    let s1 = srv_str.clone();
    let r1 = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.args([
            "wait",
            "--once",
            "--handoff-json",
            "--config",
            wc1.to_str().unwrap(),
            "--server",
            &s1,
        ])
        .output()
        .unwrap()
    })
    .await
    .unwrap();
    assert!(r1.status.success(), "r1 err: {}", String::from_utf8_lossy(&r1.stderr));
    let env1: serde_json::Value =
        serde_json::from_str(String::from_utf8(r1.stdout).unwrap().trim()).unwrap();
    let relaunch_argv: Vec<String> = env1["handoff"]["rearm"]["relaunch_argv"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(
        relaunch_argv
            .windows(2)
            .any(|w| w[0] == "--inbox-dir" && w[1] == default_inbox.to_string_lossy().as_ref()),
        "relaunch_argv must unconditionally pin default --inbox-dir: {relaunch_argv:?}"
    );
    assert!(
        relaunch_argv
            .windows(2)
            .any(|w| w[0] == "--server" && w[1] == srv_str),
        "relaunch_argv must include --server: {relaunch_argv:?}"
    );

    // Conflicting AGPOP_CONFIG alongside relaunch_argv must fail closed before polling
    let argv_conflict = relaunch_argv.clone();
    let dw_conflict = decoy_ws.clone();
    let r_conflict = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.current_dir(&dw_conflict)
            .env("AGPOP_CONFIG", dw_conflict.join(".agpop/identity.json"))
            .args(&argv_conflict)
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(!r_conflict.status.success());
    assert!(
        String::from_utf8_lossy(&r_conflict.stderr).contains("config selector conflict"),
        "unexpected conflict stderr: {}",
        String::from_utf8_lossy(&r_conflict.stderr)
    );

    // Round 2 runs with conflicting AGPOP_INBOX_DIR (other empty dir, then decoy's standard inbox)
    // and matching AGPOP_CONFIG while wrong CWD contains decoy/.agpop/identity.json
    for (idx, conflicting_inbox) in [&other_empty_inbox, &decoy_ws.join(".agpop/inbox")]
        .into_iter()
        .enumerate()
    {
        let msg_id = 726102 + idx as u64;
        let ts = 1_760_000_120_000 + idx as u64 * 1000;
        relay.enqueue(make_signed_sealed_msg(
            &[77u8; 32],
            "coord@mail.sealedbyte.com",
            &worker_pk,
            &worker_email,
            msg_id,
            ts,
            "Pinned Default R2",
            "Msg 2",
        ));
        let argv2 = relaunch_argv.clone();
        let ci = conflicting_inbox.clone();
        let dw = decoy_ws.clone();
        let wc_match = worker_cfg.clone();
        let r2 = tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(bin);
            clear_agpop_env(&mut cmd);
            cmd.current_dir(&dw)
                .env("AGPOP_INBOX_DIR", &ci)
                .env("AGPOP_CONFIG", &wc_match)
                .args(&argv2)
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(r2.status.success(), "r2[{idx}] err: {}", String::from_utf8_lossy(&r2.stderr));
        assert!(default_inbox.join(format!("mail-{ts}-id{msg_id}.json")).is_file());
    }
    assert!(!other_empty_inbox.exists(), "conflicting AGPOP_INBOX_DIR must not be created or written");
    assert!(relay.polled_mailbox_ids.lock().unwrap().iter().all(|&id| id == 7261));

    let _ = fs::remove_dir_all(&ws);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_concurrent_daemon_start_and_interleaved_stop_restart() {
    let ws = unique_test_dir("concurrent_daemon_ctl");
    let cfg = ws.join(".agpop/identity.json");
    let mailbox_id = 7271u64;
    let (email, _) = setup_identity_at(&cfg, mailbox_id, "lockbot");
    let tag = &sha256_hex(format!("{email}\0{mailbox_id}").as_bytes())[..16];
    let pid_file = ws.join(format!(".agpop/daemon-{tag}.pid"));

    let relay = MockRelay::start(mailbox_id).await;
    let bin = env!("CARGO_BIN_EXE_agpop");
    let srv_str = relay.addr.to_string();

    // 1. Two concurrent `daemon start` calls for the same identity must serialize cleanly:
    //    exactly one reports "started", the other reports "already_running", and both agree on 1 PID.
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let mut start_tasks = Vec::new();
    for _ in 0..2 {
        let b = barrier.clone();
        let c = cfg.clone();
        let s = srv_str.clone();
        start_tasks.push(tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(bin);
            clear_agpop_env(&mut cmd);
            cmd.args([
                "daemon",
                "start",
                "--config",
                c.to_str().unwrap(),
                "--sink-only",
                "--server",
                &s,
            ]);
            b.wait();
            cmd.output().unwrap()
        }));
    }
    let out1 = start_tasks.remove(0).await.unwrap();
    let out2 = start_tasks.remove(0).await.unwrap();
    assert!(out1.status.success(), "start1 err: {}", String::from_utf8_lossy(&out1.stderr));
    assert!(out2.status.success(), "start2 err: {}", String::from_utf8_lossy(&out2.stderr));
    let j1: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out1.stdout).trim()).unwrap();
    let j2: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out2.stdout).trim()).unwrap();
    let mut statuses = [j1["status"].as_str().unwrap(), j2["status"].as_str().unwrap()];
    statuses.sort();
    assert_eq!(statuses, ["already_running", "started"]);
    let initial_pid = j1["pid"].as_u64().unwrap();
    assert_eq!(initial_pid, j2["pid"].as_u64().unwrap());

    let c_st = cfg.clone();
    let st_out = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.args(["daemon", "status", "--config", c_st.to_str().unwrap()])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(st_out.status.success());
    let st_json: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&st_out.stdout).trim()).unwrap();
    assert_eq!(st_json["status"], "running");
    assert_eq!(st_json["pid"].as_u64().unwrap(), initial_pid);

    // 2. Interleaved `daemon stop` + `daemon start`: across simultaneous & tight staggers,
    //    `stop` must never remove a newly started daemon's PID control file.
    let mut observed_restarted_new_pid = false;
    for stagger_ms in [0u64, 30, 120, 300] {
        // Ensure a daemon is running before interleaving stop & start
        let ce = cfg.clone();
        let se = srv_str.clone();
        let pre = tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(bin);
            clear_agpop_env(&mut cmd);
            cmd.args([
                "daemon",
                "start",
                "--config",
                ce.to_str().unwrap(),
                "--sink-only",
                "--server",
                &se,
            ])
            .output()
            .unwrap()
        })
        .await
        .unwrap();
        assert!(pre.status.success());
        let pre_pid = serde_json::from_str::<serde_json::Value>(
            String::from_utf8_lossy(&pre.stdout).trim(),
        )
        .unwrap()["pid"]
            .as_u64()
            .unwrap();

        let b2 = std::sync::Arc::new(std::sync::Barrier::new(2));
        let b2_stop = b2.clone();
        let c_stop = cfg.clone();
        let stop_fut = tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(bin);
            clear_agpop_env(&mut cmd);
            cmd.args(["daemon", "stop", "--config", c_stop.to_str().unwrap()]);
            b2_stop.wait();
            cmd.output().unwrap()
        });

        let c_start = cfg.clone();
        let s_start = srv_str.clone();
        let start_fut = tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(bin);
            clear_agpop_env(&mut cmd);
            cmd.args([
                "daemon",
                "start",
                "--config",
                c_start.to_str().unwrap(),
                "--sink-only",
                "--server",
                &s_start,
            ]);
            b2.wait();
            if stagger_ms > 0 {
                std::thread::sleep(std::time::Duration::from_millis(stagger_ms));
            }
            cmd.output().unwrap()
        });

        let stop_res = stop_fut.await.unwrap();
        let start_res = start_fut.await.unwrap();
        assert!(
            stop_res.status.success(),
            "interleaved stop failed: {}",
            String::from_utf8_lossy(&stop_res.stderr)
        );
        assert!(
            start_res.status.success(),
            "interleaved start failed: {}",
            String::from_utf8_lossy(&start_res.stderr)
        );
        let sj: serde_json::Value =
            serde_json::from_str(String::from_utf8_lossy(&start_res.stdout).trim()).unwrap();

        if sj["status"] == "started" {
            let new_pid = sj["pid"].as_u64().unwrap();
            assert_ne!(new_pid, pre_pid);
            assert!(
                pid_file.is_file(),
                "new daemon pid file {} must NOT be removed by concurrent stop!",
                pid_file.display()
            );
            let rec: serde_json::Value =
                serde_json::from_slice(&fs::read(&pid_file).unwrap()).unwrap();
            assert_eq!(rec["pid"].as_u64().unwrap(), new_pid);

            let c_chk = cfg.clone();
            let chk = tokio::task::spawn_blocking(move || {
                let mut cmd = Command::new(bin);
                clear_agpop_env(&mut cmd);
                cmd.args(["daemon", "status", "--config", c_chk.to_str().unwrap()])
                    .output()
                    .unwrap()
            })
            .await
            .unwrap();
            assert!(chk.status.success());
            let chkj: serde_json::Value =
                serde_json::from_str(String::from_utf8_lossy(&chk.stdout).trim()).unwrap();
            assert_eq!(chkj["status"], "running");
            assert_eq!(chkj["pid"].as_u64().unwrap(), new_pid);
            observed_restarted_new_pid = true;
        }
    }
    assert!(
        observed_restarted_new_pid,
        "expected at least one interleaved stop+start cycle to start a replacement daemon"
    );

    // Cleanly stop any remaining daemon
    let c_end = cfg.clone();
    let end_stop = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.args(["daemon", "stop", "--config", c_end.to_str().unwrap()])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(end_stop.status.success());

    let _ = fs::remove_dir_all(&ws);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_user_level_consumer_lock_across_duplicate_workspaces_and_instant_takeover() {
    let ws = unique_test_dir("user_consumer_lock");
    let user_home = ws.join("user_home_agpop");
    let ws_a = ws.join("ws_a");
    let ws_b = ws.join("ws_b");
    let ws_other = ws.join("ws_other");
    let cfg_a = ws_a.join(".agpop/identity.json");
    let cfg_b = ws_b.join(".agpop/identity.json");
    let cfg_other = ws_other.join(".agpop/identity.json");

    let mailbox_id = 7301u64;
    let other_id = 7302u64;
    let (email, pk_bytes) = setup_identity_at(&cfg_a, mailbox_id, "shared");
    // Copy exact same identity.json into ws_b (simulates duplicate workspace config copy)
    fs::create_dir_all(cfg_b.parent().unwrap()).unwrap();
    fs::copy(&cfg_a, &cfg_b).unwrap();
    let (_other_email, other_pk) = setup_identity_at(&cfg_other, other_id, "other");

    // Pre-seed one local mail file in ws_b/.agpop/inbox so inbox list/read can be verified
    let inbox_b = ws_b.join(".agpop/inbox");
    fs::create_dir_all(&inbox_b).unwrap();
    let seed_msg = make_signed_sealed_msg(
        &[88u8; 32],
        "coord@mail.sealedbyte.com",
        &pk_bytes,
        &email,
        730001,
        1_760_000_200_000,
        "Existing History",
        "Body from history",
    );
    let history_item = agentpop::types::CleartextMailPayload {
        from: "coord@mail.sealedbyte.com".to_string(),
        to: email.clone(),
        subject: "Existing History".to_string(),
        text: "Body from history".to_string(),
        received_at_ms: 1_760_000_200_000,
        ..Default::default()
    };
    let _ = agentpop::client::write_new_private_mail_file(
        &inbox_b,
        1_760_000_200_000,
        730001,
        &serde_json::to_vec(&history_item).unwrap(),
    )
    .unwrap();
    let _ = seed_msg;

    let relay = MockRelay::start(mailbox_id).await;
    relay.pubkey_routes.lock().unwrap().insert(
        mailbox_id,
        serde_json::json!({
            "pubkey": hex::encode(other_pk),
            "sender_email": email,
            "to": "other@mail.sealedbyte.com",
            "max_msg_bytes": 65536,
        }),
    );

    let bin = env!("CARGO_BIN_EXE_agpop");
    let srv_str = relay.addr.to_string();

    // 1. Start `wait --once` in ws_a holding the user-level consumer lock
    let mut cmd_a = Command::new(bin);
    clear_agpop_env(&mut cmd_a);
    let mut child_a = cmd_a
        .env("AGPOP_HOME", &user_home)
        .args([
            "wait",
            "--once",
            "--config",
            cfg_a.to_str().unwrap(),
            "--server",
            &srv_str,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Wait until child_a has entered its first polling cycle (UDP probe received by MockRelay)
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline {
        if relay.udp_probes.load(Ordering::SeqCst) >= 1 {
            break;
        }
        if let Some(st) = child_a.try_wait().unwrap() {
            panic!("child_a exited unexpectedly early with status {st}");
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(relay.udp_probes.load(Ordering::SeqCst) >= 1);

    let polls_before = relay
        .polled_mailbox_ids
        .lock()
        .unwrap()
        .iter()
        .filter(|&&id| id == mailbox_id)
        .count();

    // 2. While ws_a holds the consumer lock:
    //    - ws_b `wait --once` must fail before sending any network poll
    //    - ws_b `pop` must fail before sending any network poll
    //    - ws_b `daemon start --sink-only` must fail and NOT write a daemon PID file
    for sub_args in [
        vec!["wait", "--once"],
        vec!["pop"],
        vec!["daemon", "start", "--sink-only"],
    ] {
        let cb = cfg_b.clone();
        let sb = srv_str.clone();
        let uh = user_home.clone();
        let out = tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(bin);
            clear_agpop_env(&mut cmd);
            cmd.env("AGPOP_HOME", &uh).args(sub_args).args([
                "--config",
                cb.to_str().unwrap(),
                "--server",
                &sb,
            ]);
            cmd.output().unwrap()
        })
        .await
        .unwrap();
        assert!(
            !out.status.success(),
            "duplicate consumer in ws_b must be rejected while ws_a holds lock"
        );
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("another receiver is already active"),
            "expected clear consumer-lock conflict error, got: {err}"
        );
    }

    let polls_after = relay
        .polled_mailbox_ids
        .lock()
        .unwrap()
        .iter()
        .filter(|&&id| id == mailbox_id)
        .count();
    assert_eq!(
        polls_after, polls_before,
        "rejected ws_b wait/pop/daemon start must fail BEFORE sending any poll request"
    );
    let b_pid_files: Vec<_> = fs::read_dir(ws_b.join(".agpop"))
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".pid"))
        .collect();
    assert!(
        b_pid_files.is_empty(),
        "failed daemon start in ws_b must not leave daemon PID file: {b_pid_files:?}"
    );

    // 3. While ws_a holds the consumer lock, ws_b CAN still `send`, `inbox list`, `inbox read`,
    //    and a different mailbox (`ws_other`, 7302) CAN still `pop`.
    let cb_send = cfg_b.clone();
    let sb_send = srv_str.clone();
    let uh_send = user_home.clone();
    let send_out = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.env("AGPOP_HOME", &uh_send)
            .args([
                "send",
                "--config",
                cb_send.to_str().unwrap(),
                "--server",
                &sb_send,
                "--to",
                "other@mail.sealedbyte.com",
                "--subject",
                "Ping from ws_b",
                "--body",
                "Sending stays unlocked",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        send_out.status.success(),
        "send in ws_b must work while ws_a holds consumer lock: {}",
        String::from_utf8_lossy(&send_out.stderr)
    );
    assert_eq!(relay.recorded_sends.lock().unwrap().len(), 1);

    for inbox_args in [vec!["inbox", "list"], vec!["inbox", "read", "latest"]] {
        let cb = cfg_b.clone();
        let sb = srv_str.clone();
        let uh = user_home.clone();
        let out = tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(bin);
            clear_agpop_env(&mut cmd);
            cmd.env("AGPOP_HOME", &uh)
                .args(inbox_args)
                .args(["--config", cb.to_str().unwrap(), "--server", &sb])
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(
            out.status.success(),
            "inbox command in ws_b must succeed while ws_a waits: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let co = cfg_other.clone();
    let so = srv_str.clone();
    let uho = user_home.clone();
    let other_pop = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.env("AGPOP_HOME", &uho)
            .args([
                "pop",
                "--config",
                co.to_str().unwrap(),
                "--server",
                &so,
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        other_pop.status.success(),
        "other mailbox must not be blocked by 7301 consumer lock: {}",
        String::from_utf8_lossy(&other_pop.stderr)
    );

    // 4. Takeover 1 (normal exit): deliver mail to ws_a -> ws_a saves & exits 0 -> ws_b pop takes over immediately
    relay.enqueue(make_signed_sealed_msg(
        &[88u8; 32],
        "coord@mail.sealedbyte.com",
        &pk_bytes,
        &email,
        730101,
        1_760_000_210_000,
        "Mail for A",
        "A wakes up",
    ));
    let a_out = tokio::task::spawn_blocking(move || child_a.wait_with_output().unwrap())
        .await
        .unwrap();
    assert!(
        a_out.status.success(),
        "child_a err: {}",
        String::from_utf8_lossy(&a_out.stderr)
    );
    assert!(
        ws_a.join(".agpop/inbox/mail-1760000210000-id730101.json")
            .is_file()
    );

    let cb_take1 = cfg_b.clone();
    let sb_take1 = srv_str.clone();
    let uh_take1 = user_home.clone();
    let take1 = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.env("AGPOP_HOME", &uh_take1)
            .args([
                "pop",
                "--config",
                cb_take1.to_str().unwrap(),
                "--server",
                &sb_take1,
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        take1.status.success(),
        "ws_b pop must immediately take over after ws_a exits: {}",
        String::from_utf8_lossy(&take1.stderr)
    );

    // 5. Takeover 2 (forced kill): start second ws_a wait --once, hard-kill it, then ws_b wait --once takes over immediately
    let mut cmd_a2 = Command::new(bin);
    clear_agpop_env(&mut cmd_a2);
    let mut child_a2 = cmd_a2
        .env("AGPOP_HOME", &user_home)
        .args([
            "wait",
            "--once",
            "--config",
            cfg_a.to_str().unwrap(),
            "--server",
            &srv_str,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let probes_before_a2 = relay.udp_probes.load(Ordering::SeqCst);
    let d2 = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < d2 {
        if relay.udp_probes.load(Ordering::SeqCst) > probes_before_a2 {
            break;
        }
        if let Some(st) = child_a2.try_wait().unwrap() {
            panic!("child_a2 exited unexpectedly early with status {st}");
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(relay.udp_probes.load(Ordering::SeqCst) > probes_before_a2);
    child_a2.kill().unwrap();
    let _ = child_a2.wait();

    relay.enqueue(make_signed_sealed_msg(
        &[88u8; 32],
        "coord@mail.sealedbyte.com",
        &pk_bytes,
        &email,
        730102,
        1_760_000_220_000,
        "Mail for B after kill",
        "B takes over immediately",
    ));
    let cb_take2 = cfg_b.clone();
    let sb_take2 = srv_str.clone();
    let uh_take2 = user_home.clone();
    let take2 = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.env("AGPOP_HOME", &uh_take2)
            .args([
                "wait",
                "--once",
                "--config",
                cb_take2.to_str().unwrap(),
                "--server",
                &sb_take2,
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        take2.status.success(),
        "ws_b wait --once must take over immediately after hard-killing ws_a: {}",
        String::from_utf8_lossy(&take2.stderr)
    );
    assert!(
        inbox_b.join("mail-1760000220000-id730102.json").is_file(),
        "ws_b must receive mail after hard-killing ws_a"
    );

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn test_inbox_list_broken_pipe_exits_quietly_without_stderr_panic() {
    use std::io::Read;

    let ws = unique_test_dir("inbox_broken_pipe");
    let cfg = ws.join(".agpop/identity.json");
    let inbox = ws.join(".agpop/inbox");
    let (email, _) = setup_identity_at(&cfg, 7311, "pipe");
    fs::create_dir_all(&inbox).unwrap();

    // Populate >160KB of JSON list output so it exceeds OS pipe buffers on macOS/Linux/Windows
    // and guarantees write hits BrokenPipe when downstream closes early.
    let long_subject = "S".repeat(240);
    let long_body = "B".repeat(240);
    for idx in 0..500u64 {
        let item = agentpop::types::CleartextMailPayload {
            from: "sender@mail.sealedbyte.com".to_string(),
            to: email.clone(),
            subject: format!("{long_subject}-{idx}"),
            text: format!("{long_body}-{idx}"),
            received_at_ms: 1_760_000_300_000 + idx,
            ..Default::default()
        };
        let _ = agentpop::client::write_new_private_mail_file(
            &inbox,
            1_760_000_300_000 + idx,
            731100 + idx,
            &serde_json::to_vec(&item).unwrap(),
        )
        .unwrap();
    }

    let bin = env!("CARGO_BIN_EXE_agpop");
    let mut cmd = Command::new(bin);
    clear_agpop_env(&mut cmd);
    let mut child = cmd
        .args(["inbox", "list", "--config", cfg.to_str().unwrap()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let mut prefix = [0u8; 32];
    stdout.read_exact(&mut prefix).unwrap();
    drop(stdout);

    let status = child.wait().unwrap();
    let mut err_buf = String::new();
    stderr.read_to_string(&mut err_buf).unwrap();

    assert!(prefix.starts_with(b"[{"), "unexpected prefix: {:?}", String::from_utf8_lossy(&prefix));
    assert!(
        status.success(),
        "agpop inbox list should exit 0 quietly on stdout BrokenPipe (status={status}, stderr={err_buf})"
    );
    assert!(
        err_buf.trim().is_empty(),
        "expected empty stderr on BrokenPipe, got: {err_buf}"
    );

    let _ = fs::remove_dir_all(&ws);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_equivalent_endpoints_share_consumer_lock_and_relative_agpop_home_rejected() {
    let ws = unique_test_dir("equiv_ep_rel_home");
    let user_home = ws.join("abs_agpop_home");
    let ws_a = ws.join("ws_a");
    let ws_b = ws.join("ws_b");
    let cfg_a = ws_a.join(".agpop/identity.json");
    let cfg_b = ws_b.join(".agpop/identity.json");

    let mailbox_id = 7321u64;
    let _ = setup_identity_at(&cfg_a, mailbox_id, "equiv");
    fs::create_dir_all(cfg_b.parent().unwrap()).unwrap();
    fs::copy(&cfg_a, &cfg_b).unwrap();

    let bin = env!("CARGO_BIN_EXE_agpop");

    // Part A: Equivalent HTTPS domain ports (`:443`, `:19080`, `https://HOST:8080/`) map to the
    //         same effective receive endpoint and share one consumer lock across ws_a & ws_b.
    let mut cmd_a = Command::new(bin);
    clear_agpop_env(&mut cmd_a);
    let mut child_a = cmd_a
        .env("AGPOP_HOME", &user_home)
        .args([
            "wait",
            "--once",
            "--config",
            cfg_a.to_str().unwrap(),
            "--server",
            "mail.example.invalid:443",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let locks_dir = user_home.join("locks");
    let lock_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let mut lock_held = false;
    while tokio::time::Instant::now() < lock_deadline {
        if let Ok(entries) = fs::read_dir(&locks_dir) {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("consumer-") && n.ends_with(".lock"))
                {
                    if let Ok(f) = fs::OpenOptions::new().read(true).write(true).open(&p) {
                        if matches!(f.try_lock(), Err(fs::TryLockError::WouldBlock)) {
                            lock_held = true;
                            break;
                        }
                    }
                }
            }
        }
        if lock_held {
            break;
        }
        if let Some(st) = child_a.try_wait().unwrap() {
            let mut err = String::new();
            if let Some(mut se) = child_a.stderr.take() {
                use std::io::Read;
                let _ = se.read_to_string(&mut err);
            }
            panic!("child_a exited early ({st}): {err}");
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        lock_held,
        "child_a did not acquire consumer lock in time"
    );

    for (sub_args, ep) in [
        (vec!["pop"], "mail.example.invalid:19080"),
        (vec!["wait", "--once"], "https://MAIL.EXAMPLE.INVALID:8080/"),
    ] {
        let cb = cfg_b.clone();
        let uh = user_home.clone();
        let ep_s = ep.to_string();
        let out = tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(bin);
            clear_agpop_env(&mut cmd);
            cmd.env("AGPOP_HOME", &uh)
                .args(sub_args)
                .args(["--config", cb.to_str().unwrap(), "--server", &ep_s])
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(
            !out.status.success(),
            "ws_b on equivalent domain endpoint '{ep}' must conflict with ws_a :443"
        );
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("another receiver is already active"),
            "expected consumer-lock conflict for '{ep}', got: {err}"
        );
    }

    let _ = child_a.kill();
    let _ = child_a.wait();

    // Part B: Equivalent loopback (`localhost:<p1>` vs `127.0.0.1:<p1>`) must conflict,
    //         while distinct loopback port `127.0.0.1:<p2>` stays unblocked.
    let relay1 = MockRelay::start(mailbox_id).await;
    let relay2 = MockRelay::start(mailbox_id).await;
    let mut cmd_loc = Command::new(bin);
    clear_agpop_env(&mut cmd_loc);
    let mut child_loc = cmd_loc
        .env("AGPOP_HOME", &user_home)
        .args([
            "wait",
            "--once",
            "--config",
            cfg_a.to_str().unwrap(),
            "--server",
            &format!("localhost:{}", relay1.addr.port()),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let d_loc = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < d_loc {
        if relay1.udp_probes.load(Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(relay1.udp_probes.load(Ordering::SeqCst) >= 1);

    let cb1 = cfg_b.clone();
    let uh1 = user_home.clone();
    let ep1 = relay1.addr.to_string();
    let same_loop_pop = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.env("AGPOP_HOME", &uh1)
            .args(["pop", "--config", cb1.to_str().unwrap(), "--server", &ep1])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(!same_loop_pop.status.success());
    assert!(
        String::from_utf8_lossy(&same_loop_pop.stderr)
            .contains("another receiver is already active")
    );

    let cb2 = cfg_b.clone();
    let uh2 = user_home.clone();
    let ep2 = relay2.addr.to_string();
    let other_loop_pop = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.env("AGPOP_HOME", &uh2)
            .args(["pop", "--config", cb2.to_str().unwrap(), "--server", &ep2])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        other_loop_pop.status.success(),
        "distinct loopback server must remain unblocked: {}",
        String::from_utf8_lossy(&other_loop_pop.stderr)
    );

    let _ = child_loc.kill();
    let _ = child_loc.wait();

    // Part C: Relative `AGPOP_HOME=.agpop-home` invoked from different CWDs must fail clearly
    //         and must NEVER create CWD-relative lock directories.
    for (dir, c_path, sub) in [
        (&ws_a, &cfg_a, vec!["wait", "--once"]),
        (&ws_b, &cfg_b, vec!["pop"]),
    ] {
        let d = dir.clone();
        let c = c_path.clone();
        let args_v = sub.clone();
        let out = tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(bin);
            clear_agpop_env(&mut cmd);
            cmd.current_dir(&d)
                .env("AGPOP_HOME", ".agpop-home")
                .args(args_v)
                .args([
                    "--config",
                    c.to_str().unwrap(),
                    "--server",
                    &relay2.addr.to_string(),
                ])
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(
            !out.status.success(),
            "relative AGPOP_HOME must be rejected in {}",
            dir.display()
        );
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("AGPOP_HOME") && err.contains("absolute"), "unexpected err: {err}");
        assert!(
            !dir.join(".agpop-home").exists(),
            "relative AGPOP_HOME dir must not be created in {}",
            dir.display()
        );
    }

    let _ = fs::remove_dir_all(&ws);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_v011_explicit_identity_profiles_exec_daemon_and_archived_lifecycle() {
    let ws = unique_test_dir("v011_profiles_e2e");
    let agpop_home = ws.join("agpop_home");
    let shared_cwd = ws.join("shared_cwd");
    let decoy_cfg = shared_cwd.join(".agpop/identity.json");
    let _ = setup_identity_at(&decoy_cfg, 7300, "decoy");

    // Managed profile `alpha` under <AGPOP_HOME>/profiles/alpha/identity.json
    let cfg_alpha = agpop_home.join("profiles/alpha/identity.json");
    let (email_alpha, pk_alpha) = setup_identity_at(&cfg_alpha, 7301, "alpha");

    // Self-contained sandbox workspace `beta` linked via `agpop profile link`
    let cfg_beta = ws.join("sandbox_beta/.agpop/identity.json");
    let (email_beta, pk_beta) = setup_identity_at(&cfg_beta, 7302, "beta");

    let relay_alpha = MockRelay::start(7301).await;
    let relay_beta = MockRelay::start(7302).await;
    let bin = env!("CARGO_BIN_EXE_agpop");
    let srv_alpha = relay_alpha.addr.to_string();
    let srv_beta = relay_beta.addr.to_string();

    // 1. Bare commands fail closed from shared_cwd even with ./.agpop/identity.json present
    for args in [
        vec!["pop"],
        vec!["status"],
        vec!["inbox", "list"],
        vec!["wait", "--once"],
    ] {
        let sc = shared_cwd.clone();
        let sa = srv_alpha.clone();
        let out = tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(bin);
            clear_agpop_env(&mut cmd);
            cmd.current_dir(&sc)
                .args(args)
                .args(["--server", &sa])
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(!out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("no mailbox identity selected"),
            "unexpected bare stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert_eq!(relay_alpha.udp_probes.load(Ordering::SeqCst), 0);

    // 2. Link `beta`, test leading & trailing `--as` from shared_cwd
    let ah = agpop_home.clone();
    let cb = cfg_beta.clone();
    let sc = shared_cwd.clone();
    let link_out = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.current_dir(&sc)
            .env("AGPOP_HOME", &ah)
            .args(["profile", "link", "beta", "--config", cb.to_str().unwrap()])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        link_out.status.success(),
        "profile link failed: {}",
        String::from_utf8_lossy(&link_out.stderr)
    );

    for argv in [
        vec!["--as", "alpha", "inbox", "list"],
        vec!["inbox", "list", "--as", "beta"],
    ] {
        let ah = agpop_home.clone();
        let sc = shared_cwd.clone();
        let out = tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(bin);
            clear_agpop_env(&mut cmd);
            cmd.current_dir(&sc)
                .env("AGPOP_HOME", &ah)
                .args(argv)
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(String::from_utf8(out.stdout).unwrap().trim(), "[]");
    }

    // 3. `AGPOP_PROFILE=alpha` + `wait --once --exec` where child hook invokes `agpop inbox list`
    //    (child inherits AGPOP_PROFILE=alpha + injected AGPOP_CONFIG + AGPOP_IDENTITY -> passes equivalence!)
    let sender_seed = [88u8; 32];
    relay_alpha.enqueue(make_signed_sealed_msg(
        &sender_seed,
        "coord@mail.sealedbyte.com",
        &pk_alpha,
        &email_alpha,
        730101,
        1_760_000_200_000,
        "Profile Exec Test",
        "Check child equivalence",
    ));
    let exec_marker = ws.join("exec_inbox_list.json");
    #[cfg(not(windows))]
    let hook_cmd = format!(
        "'{}' inbox list > '{}'",
        bin.replace('\'', "'\\''"),
        exec_marker.to_string_lossy().replace('\'', "'\\''")
    );
    #[cfg(windows)]
    let hook_cmd = format!("\"{bin}\" inbox list > \"{}\"", exec_marker.display());

    let ah = agpop_home.clone();
    let sc = shared_cwd.clone();
    let sa = srv_alpha.clone();
    let exec_out = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.current_dir(&sc)
            .env("AGPOP_HOME", &ah)
            .env("AGPOP_PROFILE", "alpha")
            .args(["wait", "--once", "--server", &sa, "--exec", &hook_cmd])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        exec_out.status.success(),
        "AGPOP_PROFILE wait --exec failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&exec_out.stdout),
        String::from_utf8_lossy(&exec_out.stderr)
    );
    let hook_inbox_raw = fs::read_to_string(&exec_marker).unwrap();
    assert!(
        hook_inbox_raw.contains("Profile Exec Test"),
        "expected hook `agpop inbox list` output to succeed and show mail, got: {hook_inbox_raw}"
    );

    // 4. Live daemon started under `AGPOP_PROFILE=beta` passes verify_daemon_argv_strict,
    //    `profile list` shows `watching`, `archive` refuses, and `daemon stop` shuts it down.
    let ah = agpop_home.clone();
    let sc = shared_cwd.clone();
    let sb = srv_beta.clone();
    let d_start = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.current_dir(&sc)
            .env("AGPOP_HOME", &ah)
            .env("AGPOP_PROFILE", "beta")
            .args(["daemon", "start", "--sink-only", "--server", &sb])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        d_start.status.success(),
        "daemon start under AGPOP_PROFILE failed: {}",
        String::from_utf8_lossy(&d_start.stderr)
    );

    let ah = agpop_home.clone();
    let sc = shared_cwd.clone();
    let sb = srv_beta.clone();
    let list_watching = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.current_dir(&sc)
            .env("AGPOP_HOME", &ah)
            .args(["profile", "list", "--server", &sb])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(list_watching.status.success());
    let lw_json: serde_json::Value = serde_json::from_slice(&list_watching.stdout).unwrap();
    let beta_row = lw_json["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "beta")
        .unwrap();
    assert_eq!(beta_row["mode"], "linked");
    assert_eq!(beta_row["status"], "watching");

    let ah = agpop_home.clone();
    let sc = shared_cwd.clone();
    let sb = srv_beta.clone();
    let arch_while_live = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.current_dir(&sc)
            .env("AGPOP_HOME", &ah)
            .args(["profile", "archive", "beta", "--server", &sb])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(!arch_while_live.status.success());
    assert!(
        String::from_utf8_lossy(&arch_while_live.stderr).contains("active receiver"),
        "expected archive block while daemon live: {}",
        String::from_utf8_lossy(&arch_while_live.stderr)
    );

    let ah = agpop_home.clone();
    let sc = shared_cwd.clone();
    let d_stop = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.current_dir(&sc)
            .env("AGPOP_HOME", &ah)
            .args(["--as", "beta", "daemon", "stop"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        d_stop.status.success(),
        "daemon stop failed: {}",
        String::from_utf8_lossy(&d_stop.stderr)
    );

    // 5. Archive `beta`, confirm native `identity.json` archived field blocks bare pop via --as & --config,
    //    drain remaining mail via `pop --allow-archived`, then `unarchive` & `unlink`.
    let ah = agpop_home.clone();
    let sc = shared_cwd.clone();
    let arch_ok = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.current_dir(&sc)
            .env("AGPOP_HOME", &ah)
            .args(["profile", "archive", "beta"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        arch_ok.status.success(),
        "{}",
        String::from_utf8_lossy(&arch_ok.stderr)
    );
    let disk_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&cfg_beta).unwrap()).unwrap();
    assert_eq!(disk_json["archived"], true);

    relay_beta.enqueue(make_signed_sealed_msg(
        &sender_seed,
        "coord@mail.sealedbyte.com",
        &pk_beta,
        &email_beta,
        730201,
        1_760_000_210_000,
        "Final Mail Before Decommission",
        "Drain me with --allow-archived",
    ));

    let probes_before = relay_beta.udp_probes.load(Ordering::SeqCst);
    for sel in [
        vec!["--as", "beta"],
        vec!["--config", cfg_beta.to_str().unwrap()],
    ] {
        let ah = agpop_home.clone();
        let sc = shared_cwd.clone();
        let sb = srv_beta.clone();
        let sel_owned: Vec<String> = sel.into_iter().map(String::from).collect();
        let blocked = tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(bin);
            clear_agpop_env(&mut cmd);
            cmd.current_dir(&sc)
                .env("AGPOP_HOME", &ah)
                .args(["pop", "--server", &sb])
                .args(&sel_owned)
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(!blocked.status.success());
        assert!(String::from_utf8_lossy(&blocked.stderr).contains("archived"));
    }
    assert_eq!(relay_beta.udp_probes.load(Ordering::SeqCst), probes_before);

    let ah = agpop_home.clone();
    let sc = shared_cwd.clone();
    let sb = srv_beta.clone();
    let drain_out = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.current_dir(&sc)
            .env("AGPOP_HOME", &ah)
            .args(["--as", "beta", "pop", "--allow-archived", "--server", &sb])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        drain_out.status.success(),
        "pop --allow-archived failed: {}",
        String::from_utf8_lossy(&drain_out.stderr)
    );
    let drained: Vec<CleartextMailPayload> =
        serde_json::from_str(String::from_utf8(drain_out.stdout).unwrap().trim()).unwrap();
    assert_eq!(drained.len(), 1);
    assert_eq!(drained[0].subject, "Final Mail Before Decommission");

    let ah = agpop_home.clone();
    let sc = shared_cwd.clone();
    let unarch_out = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.current_dir(&sc)
            .env("AGPOP_HOME", &ah)
            .args(["profile", "unarchive", "beta"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(unarch_out.status.success());

    let ah = agpop_home.clone();
    let sc = shared_cwd.clone();
    let sb = srv_beta.clone();
    let pop_after = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.current_dir(&sc)
            .env("AGPOP_HOME", &ah)
            .args(["--as", "beta", "pop", "--server", &sb])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        pop_after.status.success(),
        "{}",
        String::from_utf8_lossy(&pop_after.stderr)
    );
    assert_eq!(String::from_utf8(pop_after.stdout).unwrap().trim(), "[]");

    // Unlinking `beta` leaves workspace cfg_beta intact; unlinking managed `alpha` is refused
    let ah = agpop_home.clone();
    let sc = shared_cwd.clone();
    let unlink_beta = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.current_dir(&sc)
            .env("AGPOP_HOME", &ah)
            .args(["profile", "unlink", "beta"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(unlink_beta.status.success());
    assert!(cfg_beta.exists());

    let ah = agpop_home.clone();
    let sc = shared_cwd.clone();
    let unlink_alpha = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.current_dir(&sc)
            .env("AGPOP_HOME", &ah)
            .args(["profile", "unlink", "alpha"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(!unlink_alpha.status.success());
    assert!(String::from_utf8_lossy(&unlink_alpha.stderr).contains("managed profile"));

    // 6. Live `wait` over `localhost:<port>` matches lock key in `profile list` & `profile archive`,
    //    and `status` on an archived identity with pending ticket/team metadata performs zero network/disk writes.
    let ah = agpop_home.clone();
    let cb = cfg_beta.clone();
    let sc = shared_cwd.clone();
    let relink_out = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.current_dir(&sc)
            .env("AGPOP_HOME", &ah)
            .args(["profile", "link", "beta", "--config", cb.to_str().unwrap()])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(relink_out.status.success());

    let localhost_ep = format!("localhost:{}", relay_beta.addr.port());
    let mut wait_cmd = Command::new(bin);
    clear_agpop_env(&mut wait_cmd);
    let mut wait_child = wait_cmd
        .current_dir(&shared_cwd)
        .env("AGPOP_HOME", &agpop_home)
        .args(["--as", "beta", "wait", "--timeout", "30", "--server", &localhost_ep])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let lock_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut saw_watching = false;
    while tokio::time::Instant::now() < lock_deadline {
        if let Some(st) = wait_child.try_wait().unwrap() {
            panic!("localhost wait child exited unexpectedly: {st}");
        }
        let ah = agpop_home.clone();
        let sc = shared_cwd.clone();
        let ep = localhost_ep.clone();
        let list_out = tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(bin);
            clear_agpop_env(&mut cmd);
            cmd.current_dir(&sc)
                .env("AGPOP_HOME", &ah)
                .args(["profile", "list", "--server", &ep])
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        if list_out.status.success() {
            let j: serde_json::Value = serde_json::from_slice(&list_out.stdout).unwrap();
            if j["profiles"]
                .as_array()
                .and_then(|arr| arr.iter().find(|r| r["name"] == "beta"))
                .is_some_and(|r| r["status"] == "watching")
            {
                saw_watching = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        saw_watching,
        "profile list --server {localhost_ep} must detect live localhost wait"
    );

    let ah = agpop_home.clone();
    let sc = shared_cwd.clone();
    let ep = localhost_ep.clone();
    let arch_loc_blocked = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.current_dir(&sc)
            .env("AGPOP_HOME", &ah)
            .args(["profile", "archive", "beta", "--server", &ep])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(!arch_loc_blocked.status.success());
    assert!(String::from_utf8_lossy(&arch_loc_blocked.stderr).contains("active receiver"));

    let _ = wait_child.kill();
    let _ = wait_child.wait();

    // Archive beta, inject pending_team_role + ticket, verify `status` makes 0 HTTP hits and 0 file changes
    let ah = agpop_home.clone();
    let sc = shared_cwd.clone();
    let arch_beta2 = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.current_dir(&sc)
            .env("AGPOP_HOME", &ah)
            .args(["profile", "archive", "beta"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(arch_beta2.status.success());

    let mut beta_raw_val: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&cfg_beta).unwrap()).unwrap();
    beta_raw_val["ticket"] = serde_json::Value::String("tk-should-not-claim".to_string());
    beta_raw_val["pending_team_role"] = serde_json::Value::String("ShouldNotClaim".to_string());
    fs::write(&cfg_beta, serde_json::to_vec_pretty(&beta_raw_val).unwrap()).unwrap();
    let beta_bytes_before = fs::read(&cfg_beta).unwrap();

    let spy_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let spy_addr = spy_tcp.local_addr().unwrap();
    let spy_hits = Arc::new(AtomicUsize::new(0));
    let spy_hits_bg = spy_hits.clone();
    let spy_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = spy_tcp.accept().await {
            spy_hits_bg.fetch_add(1, Ordering::SeqCst);
            let _ = s
                .write_all(b"HTTP/1.1 500 Unexpected\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    });

    let ah = agpop_home.clone();
    let sc = shared_cwd.clone();
    let spy_str = spy_addr.to_string();
    let status_out = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.current_dir(&sc)
            .env("AGPOP_HOME", &ah)
            .args(["--as", "beta", "status", "--server", &spy_str])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    spy_task.abort();
    assert!(
        status_out.status.success(),
        "archived status failed: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let st_json: serde_json::Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(st_json["archived"], true);
    assert_eq!(spy_hits.load(Ordering::SeqCst), 0);
    assert_eq!(fs::read(&cfg_beta).unwrap(), beta_bytes_before);

    // Subprocess isolation check: `profile link`, `unarchive`, `unlink` never create `<AGPOP_HOME>/locks`
    let fresh_home = ws.join("fresh_no_locks_home");
    for sub in [
        vec![
            "profile".to_string(),
            "link".to_string(),
            "fresh_b".to_string(),
            "--config".to_string(),
            cfg_beta.to_str().unwrap().to_string(),
        ],
        vec!["profile".into(), "unarchive".into(), "fresh_b".into()],
        vec!["profile".into(), "unlink".into(), "fresh_b".into()],
    ] {
        let fh = fresh_home.clone();
        let sc = shared_cwd.clone();
        let out = tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(bin);
            clear_agpop_env(&mut cmd);
            cmd.current_dir(&sc).env("AGPOP_HOME", &fh).args(sub).output().unwrap()
        })
        .await
        .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }
    assert!(
        !fresh_home.join("locks").exists(),
        "link/unarchive/unlink must not touch or create locks/"
    );

    let _ = fs::remove_dir_all(&ws);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_v012_configurable_server_global_config_per_identity_lock_and_trusted_roots() {
    let ws = unique_test_dir("v012_server_config_e2e");
    let agpop_home = ws.join("agpop_home");
    let cfg_alpha = agpop_home.join("profiles/alpha/identity.json");
    let cfg_beta = agpop_home.join("profiles/beta/identity.json");
    let (_email_a, _pk_a) = setup_identity_at(&cfg_alpha, 7401, "alpha");
    let (_email_b, _pk_b) = setup_identity_at(&cfg_beta, 7402, "beta");

    let relay_a = MockRelay::start(7401).await;
    let relay_b = MockRelay::start(7402).await;
    let relay_c = MockRelay::start(7403).await;
    let bin = env!("CARGO_BIN_EXE_agpop");
    let srv_a = relay_a.addr.to_string();
    let srv_b = relay_b.addr.to_string();
    let srv_c = relay_c.addr.to_string();

    // 1. Configure `<AGPOP_HOME>/config.json` via `agpop config` CLI
    let ah = agpop_home.clone();
    let sc = srv_c.clone();
    let cfg_set_out = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.env("AGPOP_HOME", &ah)
            .args(["config", "set-server", &sc])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(cfg_set_out.status.success(), "{}", String::from_utf8_lossy(&cfg_set_out.stderr));

    let ah = agpop_home.clone();
    let cfg_show = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.env("AGPOP_HOME", &ah).args(["config", "show"]).output().unwrap()
    })
    .await
    .unwrap();
    assert!(cfg_show.status.success());
    let show_json: serde_json::Value = serde_json::from_slice(&cfg_show.stdout).unwrap();
    assert_eq!(show_json["default_server"], srv_c);
    assert_eq!(show_json["effective_default_server_source"], "config_json");

    // 2. Pin `alpha` -> `relay_a` and `beta` -> `relay_b` using `agpop profile set-server`
    for (name, ep) in [("alpha", &srv_a), ("beta", &srv_b)] {
        let ah = agpop_home.clone();
        let nm = name.to_string();
        let ep_s = ep.clone();
        let out = tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(bin);
            clear_agpop_env(&mut cmd);
            cmd.env("AGPOP_HOME", &ah)
                .args(["profile", "set-server", &nm, "--server", &ep_s])
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(out.status.success(), "set-server {name} failed: {}", String::from_utf8_lossy(&out.stderr));
    }

    // 3. Running `pop` WITHOUT `--server` routes `alpha` -> `relay_a` and `beta` -> `relay_b`
    //    even though global `default_server` is `relay_c`!
    for name in ["alpha", "beta"] {
        let ah = agpop_home.clone();
        let nm = name.to_string();
        let out = tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(bin);
            clear_agpop_env(&mut cmd);
            cmd.env("AGPOP_HOME", &ah)
                .args(["--as", &nm, "pop"])
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(out.status.success(), "pop {name} failed: {}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(String::from_utf8(out.stdout).unwrap().trim(), "[]");
    }
    assert_eq!(relay_a.udp_probes.load(Ordering::SeqCst), 1);
    assert_eq!(relay_b.udp_probes.load(Ordering::SeqCst), 1);
    assert_eq!(relay_c.udp_probes.load(Ordering::SeqCst), 0);

    // 4. Live multi-server `profile list` & `profile archive`: spawn `wait` for both `alpha` (`relay_a`)
    //    and `beta` (`relay_b`) without passing `--server` to either `wait` or `profile list`/`archive`.
    let mut cmd_a = Command::new(bin);
    clear_agpop_env(&mut cmd_a);
    let mut wait_a = cmd_a
        .env("AGPOP_HOME", &agpop_home)
        .args(["--as", "alpha", "wait", "--timeout", "30"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut cmd_b = Command::new(bin);
    clear_agpop_env(&mut cmd_b);
    let mut wait_b = cmd_b
        .env("AGPOP_HOME", &agpop_home)
        .args(["--as", "beta", "wait", "--timeout", "30"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut both_watching = false;
    while tokio::time::Instant::now() < deadline {
        if let Some(st) = wait_a.try_wait().unwrap() {
            panic!("wait_a exited unexpectedly: {st}");
        }
        if let Some(st) = wait_b.try_wait().unwrap() {
            panic!("wait_b exited unexpectedly: {st}");
        }
        let ah = agpop_home.clone();
        let list_out = tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(bin);
            clear_agpop_env(&mut cmd);
            cmd.env("AGPOP_HOME", &ah).args(["profile", "list"]).output().unwrap()
        })
        .await
        .unwrap();
        if list_out.status.success() {
            let j: serde_json::Value = serde_json::from_slice(&list_out.stdout).unwrap();
            let arr = j["profiles"].as_array().unwrap();
            let a_ok = arr
                .iter()
                .find(|r| r["name"] == "alpha")
                .is_some_and(|r| r["status"] == "watching" && r["server"] == srv_a);
            let b_ok = arr
                .iter()
                .find(|r| r["name"] == "beta")
                .is_some_and(|r| r["status"] == "watching" && r["server"] == srv_b);
            if a_ok && b_ok {
                both_watching = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(both_watching, "single `agpop profile list` must detect both watchers across different servers");

    // `agpop profile archive alpha` (without `--server`) refuses using alpha's pinned `relay_a` lock key
    let ah = agpop_home.clone();
    let arch_blocked = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.env("AGPOP_HOME", &ah).args(["profile", "archive", "alpha"]).output().unwrap()
    })
    .await
    .unwrap();
    assert!(!arch_blocked.status.success());
    assert!(String::from_utf8_lossy(&arch_blocked.stderr).contains("active receiver"));

    let _ = wait_a.kill();
    let _ = wait_a.wait();
    let _ = wait_b.kill();
    let _ = wait_b.wait();

    // 5. Daemon started WITHOUT `--server` inherits config.json `relay_c` and pins `--server` +
    //    `AGPOP_SERVER` onto the background daemon & its `--exec` hooks even if config.json later changes.
    let cfg_gamma = agpop_home.join("profiles/gamma/identity.json");
    let (email_c, pk_c) = setup_identity_at(&cfg_gamma, 7403, "gamma");
    let hook_srv_marker = ws.join("daemon_hook_server.txt");
    #[cfg(not(windows))]
    let daemon_hook = format!(
        "printf '%s' \"$AGPOP_SERVER\" > '{}'",
        hook_srv_marker.to_string_lossy().replace('\'', "'\\''")
    );
    #[cfg(windows)]
    let daemon_hook = format!("echo %AGPOP_SERVER%>\"{}\"", hook_srv_marker.display());

    let ah = agpop_home.clone();
    let dh = daemon_hook.clone();
    let d_start = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.env("AGPOP_HOME", &ah)
            .args(["--as", "gamma", "daemon", "start", "--exec", &dh])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        d_start.status.success(),
        "daemon start via config.json default failed: {}",
        String::from_utf8_lossy(&d_start.stderr)
    );

    // Mutate config.json away from `relay_c` AFTER daemon started; running daemon + `--exec` must stay pinned to `relay_c`
    let ah = agpop_home.clone();
    let cfg_flip = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.env("AGPOP_HOME", &ah)
            .args(["config", "set-server", "127.0.0.1:1"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(cfg_flip.status.success());

    relay_c.enqueue(make_signed_sealed_msg(
        &[0x99u8; 32],
        "coord@mail.sealedbyte.com",
        &pk_c,
        &email_c,
        740301,
        1_760_000_300_000,
        "Pinned Daemon Server Test",
        "Check AGPOP_SERVER pinning",
    ));
    let hook_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < hook_deadline {
        if hook_srv_marker.is_file() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(hook_srv_marker.is_file(), "daemon --exec hook did not fire after config.json mutation");
    assert_eq!(fs::read_to_string(&hook_srv_marker).unwrap().trim(), srv_c);

    let ah = agpop_home.clone();
    let d_stop = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.env("AGPOP_HOME", &ah)
            .args(["--as", "gamma", "daemon", "stop"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(d_stop.status.success(), "{}", String::from_utf8_lossy(&d_stop.stderr));

    let _ = fs::remove_dir_all(&ws);
}

async fn start_team_card_mock_server() -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::Mutex<Vec<(u64, serde_json::Value)>>>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(u64, serde_json::Value)>::new()));
    let recorded_bg = recorded.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let rec = recorded_bg.clone();
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    let n = match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    raw.extend_from_slice(&buf[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            let hdr = String::from_utf8_lossy(&raw[..pos]);
                            for line in hdr.lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        content_len = v.trim().parse::<usize>().unwrap_or(0);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(end) = header_end {
                        if raw.len() >= end + content_len {
                            break;
                        }
                    }
                }
                let Some(end) = header_end else {
                    return;
                };
                let head = String::from_utf8_lossy(&raw[..end]);
                let first_line = head.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                let body_bytes = &raw[end..std::cmp::min(raw.len(), end + content_len)];
                let id_opt = path
                    .strip_prefix("/v1/team/")
                    .and_then(|s| s.parse::<u64>().ok());

                let (status_line, resp_body) = match (method, id_opt) {
                    ("PUT", Some(8803)) => (
                        "403 Forbidden",
                        serde_json::json!({"error": "mailbox is not in a team"}).to_string(),
                    ),
                    ("PUT", Some(id)) => {
                        let parsed: serde_json::Value =
                            serde_json::from_slice(body_bytes).unwrap_or(serde_json::Value::Null);
                        rec.lock().unwrap().push((id, parsed));
                        (
                            "200 OK",
                            serde_json::json!({
                                "team_name": "test-team",
                                "self_id": id,
                                "self_email": format!("bot-{id}@mail.sealedbyte.com"),
                                "member_count": 0,
                                "members": [],
                            })
                            .to_string(),
                        )
                    }
                    _ => ("404 Not Found", r#"{"error":"not found"}"#.to_string()),
                };

                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (addr, recorded)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_v0121_global_host_label_config_shared_fallback_and_sync() {
    let ws = unique_test_dir("v0121_host_label_sync");
    let shared_user_home = ws.join("shared_user_home");
    let primary_agpop_home = shared_user_home.join(".agpop");
    let sandbox_agpop_home = ws.join("sandbox_agpop_home");
    fs::create_dir_all(&primary_agpop_home).unwrap();
    fs::create_dir_all(&sandbox_agpop_home).unwrap();

    let (mock_addr, recorded) = start_team_card_mock_server().await;
    let mock_srv = mock_addr.to_string();
    let bin = env!("CARGO_BIN_EXE_agpop");

    // 1. Invalid label fails before writing config.json
    let ah = primary_agpop_home.clone();
    let su = shared_user_home.clone();
    let bad_out = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.env("HOME", &su)
            .env("USERPROFILE", &su)
            .env("AGPOP_HOME", &ah)
            .args(["config", "set-host-label", "主机 A"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(!bad_out.status.success());
    assert!(!primary_agpop_home.join("config.json").exists());

    // 2. Build 5 profiles in primary AGPOP_HOME before configuring host-label:
    //    - p_managed (8801): eligible managed profile
    //    - p_linked (8802): eligible linked profile in external workspace
    //    - p_non_team (8803): mock returns 403 not_in_team -> skipped
    //    - p_pinned (8804): has sibling `host_label` file -> skipped cleanly (zero HTTP)
    //    - p_archived (8805): archived=true -> skipped cleanly (zero HTTP)
    let make_ident = |id: u64, prefix: &str, archived: bool| {
        let mut ident = generate_fresh_identity(prefix);
        ident.id = Some(id);
        ident.email = Some(format!("{prefix}-{id}@mail.sealedbyte.com"));
        ident.token = Some(format!("tok_{id}"));
        ident.server = Some(mock_srv.clone());
        ident.archived = archived;
        ident
    };

    save_identity(
        &primary_agpop_home.join("profiles/p_managed/identity.json"),
        &make_ident(8801, "mgr", false),
    )
    .unwrap();
    let linked_cfg = ws.join("ext_linked/.agpop/identity.json");
    save_identity(&linked_cfg, &make_ident(8802, "lnk", false)).unwrap();
    let ah = primary_agpop_home.clone();
    let su = shared_user_home.clone();
    let lcfg = linked_cfg.clone();
    let link_out = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.env("HOME", &su)
            .env("USERPROFILE", &su)
            .env("AGPOP_HOME", &ah)
            .args([
                "profile",
                "link",
                "p_linked",
                "--config",
                lcfg.to_str().unwrap(),
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(link_out.status.success(), "{}", String::from_utf8_lossy(&link_out.stderr));

    save_identity(
        &primary_agpop_home.join("profiles/p_non_team/identity.json"),
        &make_ident(8803, "solo", false),
    )
    .unwrap();
    let pinned_cfg = primary_agpop_home.join("profiles/p_pinned/identity.json");
    save_identity(&pinned_cfg, &make_ident(8804, "pin", false)).unwrap();
    fs::write(pinned_cfg.parent().unwrap().join("host_label"), "pinned-box\n").unwrap();

    save_identity(
        &primary_agpop_home.join("profiles/p_archived/identity.json"),
        &make_ident(8805, "arch", true),
    )
    .unwrap();

    // 3. `agpop config set-host-label mac-studio --sync` writes config.json & syncs eligible profiles
    let ah = primary_agpop_home.clone();
    let su = shared_user_home.clone();
    let set_sync_out = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.env("HOME", &su)
            .env("USERPROFILE", &su)
            .env("AGPOP_HOME", &ah)
            .args(["config", "set-host-label", "mac-studio", "--sync"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        set_sync_out.status.success(),
        "set-host-label --sync failed: {}",
        String::from_utf8_lossy(&set_sync_out.stderr)
    );
    let set_json: serde_json::Value = serde_json::from_slice(&set_sync_out.stdout).unwrap();
    assert_eq!(set_json["default_host_label"], "mac-studio");
    assert_eq!(set_json["effective_host_label"], "mac-studio");
    assert_eq!(set_json["effective_host_label_source"], "config_json");
    assert_eq!(set_json["sync"]["target_host_tag"], "mac-studio");
    assert_eq!(set_json["sync"]["total"], 5);
    assert_eq!(set_json["sync"]["synced"], 2);
    assert_eq!(set_json["sync"]["skipped"], 3);
    assert_eq!(set_json["sync"]["failed"], 0);

    let profs = set_json["sync"]["profiles"].as_array().unwrap();
    let status_for = |name: &str| {
        profs
            .iter()
            .find(|p| p["name"] == name)
            .cloned()
            .unwrap_or_else(|| panic!("missing sync entry for {name}"))
    };
    assert_eq!(status_for("p_managed")["status"], "synced");
    assert_eq!(status_for("p_linked")["status"], "synced");
    assert_eq!(status_for("p_pinned")["reason"], "per_mailbox_host_label_override");
    assert_eq!(status_for("p_archived")["reason"], "archived");
    assert_eq!(status_for("p_non_team")["reason"], "not_in_team");

    {
        let mut calls = recorded.lock().unwrap();
        assert_eq!(calls.len(), 2);
        let mut ids: Vec<u64> = calls.iter().map(|(id, _)| *id).collect();
        ids.sort();
        assert_eq!(ids, vec![8801, 8802]);
        for (_, body) in calls.iter() {
            assert_eq!(body, &serde_json::json!({"host_tag": "mac-studio"}));
        }
        calls.clear();
    }

    // 4. Custom `AGPOP_HOME` sandbox inherits `mac-studio` via read-only shared `~/.agpop/config.json` fallback
    let sbx_cfg = ws.join("sandbox_ws/.agpop/identity.json");
    save_identity(&sbx_cfg, &make_ident(8806, "sbx", false)).unwrap();

    let sbx_home = sandbox_agpop_home.clone();
    let su = shared_user_home.clone();
    let sbx_show = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.env("HOME", &su)
            .env("USERPROFILE", &su)
            .env("AGPOP_HOME", &sbx_home)
            .args(["config", "show"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(sbx_show.status.success());
    let sbx_show_json: serde_json::Value = serde_json::from_slice(&sbx_show.stdout).unwrap();
    assert_eq!(sbx_show_json["default_host_label"], serde_json::Value::Null);
    assert_eq!(sbx_show_json["effective_host_label"], "mac-studio");
    assert_eq!(
        sbx_show_json["effective_host_label_source"],
        "shared_config_json"
    );

    let sbx_home = sandbox_agpop_home.clone();
    let su = shared_user_home.clone();
    let sc = sbx_cfg.clone();
    let sbx_team = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.env("HOME", &su)
            .env("USERPROFILE", &su)
            .env("AGPOP_HOME", &sbx_home)
            .args(["team", "--config", sc.to_str().unwrap(), "--refresh-env"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(sbx_team.status.success(), "{}", String::from_utf8_lossy(&sbx_team.stderr));
    {
        let mut calls = recorded.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, 8806);
        assert_eq!(calls[0].1["host_tag"], "mac-studio");
        calls.clear();
    }

    // 5. `unset-host-label --sync` clears `default_host_label` and restores deterministic `h-...` host_tag
    let ah = primary_agpop_home.clone();
    let su = shared_user_home.clone();
    let unset_sync_out = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(bin);
        clear_agpop_env(&mut cmd);
        cmd.env("HOME", &su)
            .env("USERPROFILE", &su)
            .env("AGPOP_HOME", &ah)
            .args(["config", "unset-host-label", "--sync"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        unset_sync_out.status.success(),
        "unset-host-label --sync failed: {}",
        String::from_utf8_lossy(&unset_sync_out.stderr)
    );
    let unset_json: serde_json::Value = serde_json::from_slice(&unset_sync_out.stdout).unwrap();
    assert_eq!(unset_json["default_host_label"], serde_json::Value::Null);
    assert_eq!(
        unset_json["effective_host_label_source"],
        "machine_id_or_fallback"
    );
    let fallback_tag = unset_json["effective_host_label"].as_str().unwrap().to_string();
    assert!(fallback_tag.starts_with("h-"), "expected h-xxxxxx fallback, got {fallback_tag}");
    assert_eq!(unset_json["sync"]["synced"], 2);
    assert_eq!(unset_json["sync"]["skipped"], 3);

    {
        let calls = recorded.lock().unwrap();
        assert_eq!(calls.len(), 2);
        for (_, body) in calls.iter() {
            assert_eq!(body, &serde_json::json!({"host_tag": fallback_tag}));
        }
    }

    let _ = fs::remove_dir_all(&ws);
}
