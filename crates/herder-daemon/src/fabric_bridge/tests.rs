use std::collections::BTreeMap;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use herder_adapters::fake::FakeAdapter;
use herder_protocol::{
    EventBody, PermissionMode, Project, ProjectId, Provider, SecretValue, SessionId, SessionStatus,
    TurnId,
};
use herder_store::Store;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, duplex};
use tokio::net::UnixStream;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::delegation::DelegationVerifier;
use super::server::{MAX_REQUEST_BYTES, handle_lines, handle_request};
use super::*;
use crate::config::FabricBridgeConfig;
use crate::session::{
    AccountConfig, Accounts, Adapters, Endpoint, EndpointKey, SessionManager, Setup,
};
use crate::{Hub, worktree::Worktrees};

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("herder-{}", Uuid::new_v4().simple()));
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Fixture {
    cfg: FabricBridgeConfig,
    sessions: SessionManager,
    verifier: DelegationVerifier,
    signer: Ed25519KeyPair,
    shutdown: CancellationToken,
    dir: TestDir,
}

impl Fixture {
    async fn open(script: &str) -> Self {
        let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let signer = Ed25519KeyPair::from_pkcs8(key.as_ref()).unwrap();
        let cfg = FabricBridgeConfig {
            enabled: true,
            socket_path: None,
            trust_domain: "personal".into(),
            tenant_scope: "home".into(),
            trusted_keys: BTreeMap::from([(
                "issuer".into(),
                crate::update::release::hex(signer.public_key().as_ref()),
            )]),
            allow_full_access: false,
        };
        let dir = TestDir::new();
        let verifier = DelegationVerifier::open(&cfg, &dir.0).unwrap();
        let mut adapters = Adapters::new();
        adapters.register(
            Provider::Codex,
            Arc::new(FakeAdapter::new(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("fixtures/session")
                    .join(script),
            )),
        );
        let accounts = Accounts::from([(
            AccountId::new("test-account"),
            AccountConfig {
                provider: Provider::Codex,
                label: "test".into(),
                config_dir: Some(dir.0.join("private-cli-state")),
                fallback: false,
                endpoint: Some(Endpoint {
                    url: "http://bridge-fixture.invalid".into(),
                    key: EndpointKey::Held(SecretValue::new("***").unwrap()),
                }),
            },
        )]);
        let shutdown = CancellationToken::new();
        let sessions = SessionManager::open(
            Setup {
                store: Store::open(dir.0.join("herder.db")).unwrap(),
                adapters,
                accounts,
                sink: Arc::new(Hub::default()),
                turn_ids: Box::new(|| TurnId::new("turn-1")),
                worktrees: Worktrees::new(dir.0.join("worktrees")),
                attachments: dir.0.join("attachments"),
                chats: dir.0.join("chats"),
            },
            shutdown.clone(),
        )
        .await
        .unwrap();
        Self {
            cfg,
            sessions,
            verifier,
            signer,
            shutdown,
            dir,
        }
    }

    fn sign(&self, claims: &Value, receipt: Option<&str>) -> SignedDelegationEnvelope {
        let token_payload_json = claims.to_string();
        let mut message = b"logos:delegation:v1:".to_vec();
        message.extend_from_slice(token_payload_json.as_bytes());
        SignedDelegationEnvelope {
            token_payload_json,
            key_id: "issuer".into(),
            signature_b64: URL_SAFE_NO_PAD.encode(self.signer.sign(&message).as_ref()),
            approval_receipt_id: receipt.map(str::to_owned),
        }
    }

    fn request(
        &self,
        slug: &str,
        risk: &str,
        receipt: Option<&str>,
        command: Value,
    ) -> FabricBridgeRequest {
        self.request_with(claims(slug, risk), receipt, command)
    }

    fn request_with(
        &self,
        claims: Value,
        receipt: Option<&str>,
        command: Value,
    ) -> FabricBridgeRequest {
        serde_json::from_value(json!({
            "request_id": "request-1",
            "delegation": self.sign(&claims, receipt),
            "command": command,
        }))
        .unwrap()
    }

    async fn send(&self, request: FabricBridgeRequest) -> FabricBridgeResponse {
        handle_request(request, &self.verifier, &self.sessions, &self.shutdown).await
    }

    async fn create_chat(&self) -> SessionId {
        let response = self
            .send(self.request(
                "session-create",
                "R2",
                Some("create-receipt"),
                create_chat(),
            ))
            .await;
        let Some(FabricBridgeResult::SessionCreated { session_id, .. }) = response.result else {
            panic!("session creation failed: {:?}", response.error_code);
        };
        SessionId::new(session_id)
    }

    async fn wait_for_status(&self, id: &SessionId, status: SessionStatus) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !self
                .sessions
                .sessions()
                .await
                .unwrap()
                .iter()
                .any(|session| session.session_id == *id && session.status == status)
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("session did not reach the expected status");
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

fn claims(slug: &str, risk: &str) -> Value {
    json!({
        "jti": Uuid::new_v4(),
        "trust_domain": "personal",
        "tenant_scope": "home",
        "acting_for": "user:test",
        "actor_agent": "agent:cortex",
        "device_id": "spiffe://logos/td/personal/t/home/dev/test/role/client",
        "allowed_tools": [format!("logos:coding:home:tool/{slug}")],
        "risk_ceiling": risk,
        "expires_at": "2999-11-27T11:10:09.123456Z",
    })
}

fn inspect() -> Value {
    json!({"type": "session_inspect"})
}

fn create_chat() -> Value {
    json!({"type": "session_create", "chat": true})
}

fn assert_denied(response: FabricBridgeResponse, code: &str) {
    assert!(!response.ok);
    assert_eq!(response.request_id, "request-1");
    assert_eq!(response.error_code.as_deref(), Some(code));
    assert!(response.result.is_none());
}

#[tokio::test]
async fn r0_inspection_has_only_sanitized_session_and_provider_fields() {
    let fixture = Fixture::open("first.jsonl").await;
    let session_id = fixture.create_chat().await;
    let request = fixture.request("session-inspect", "R0", None, inspect());
    let response = fixture.send(request).await;
    assert_eq!(
        serde_json::to_value(&response).unwrap(),
        json!({
            "request_id": "request-1",
            "ok": true,
            "result": {
                "type": "inspected",
                "sessions": [{
                    "session_id": session_id, "provider": "codex", "title": "", "status": "idle",
                    "branch": null, "permission_mode": "ask",
                }],
                "providers": [{"provider": "codex", "account_count": 1}],
            },
        })
    );
    let wire = serde_json::to_string(&response).unwrap();
    for forbidden in [
        "config_dir",
        "endpoint",
        "key",
        "private-cli-state",
        "bridge-fixture.invalid",
    ] {
        assert!(!wire.contains(forbidden));
    }
}

#[tokio::test]
async fn invalid_signatures_are_refused() {
    let fixture = Fixture::open("first.jsonl").await;
    let valid = fixture.request("session-inspect", "R0", None, inspect());
    let mut tampered = valid.clone();
    tampered.delegation.token_payload_json.push(' ');
    let mut unknown = valid.clone();
    unknown.delegation.key_id = "untrusted".into();
    let mut malformed = valid;
    malformed.delegation.signature_b64 = "AA".into();
    for request in [tampered, unknown, malformed] {
        assert_denied(fixture.send(request).await, "invalid_signature");
    }
}

#[tokio::test]
async fn expired_delegations_are_refused() {
    let fixture = Fixture::open("first.jsonl").await;
    let mut token = claims("session-inspect", "R0");
    token["expires_at"] = json!("2000-01-01T00:00:00.123456Z");
    let request = fixture.request_with(token, None, inspect());
    assert_denied(fixture.send(request).await, "token_expired");
}

#[tokio::test]
async fn cross_tenant_and_cross_domain_delegations_are_refused() {
    let fixture = Fixture::open("first.jsonl").await;
    for field in ["tenant_scope", "trust_domain"] {
        let mut token = claims("session-inspect", "R0");
        token[field] = json!("another-scope");
        let request = fixture.request_with(token, None, inspect());
        assert_denied(fixture.send(request).await, "isolation_violation");
    }
}

#[tokio::test]
async fn tool_and_risk_must_both_be_in_scope() {
    let fixture = Fixture::open("first.jsonl").await;
    for (slug, risk) in [("session-inspect", "R2"), ("session-create", "R1")] {
        let request = fixture.request(slug, risk, Some("receipt"), create_chat());
        assert_denied(fixture.send(request).await, "scope_denied");
    }
    let request = fixture.request("session-inspect", "r0", None, inspect());
    assert_denied(fixture.send(request).await, "invalid_token");
}

#[tokio::test]
async fn r2_create_requires_a_nonblank_receipt() {
    let fixture = Fixture::open("first.jsonl").await;
    for receipt in [None, Some(" \t ")] {
        let request = fixture.request("session-create", "R2", receipt, create_chat());
        assert_denied(fixture.send(request).await, "hitl_required");
    }
    assert!(fixture.sessions.sessions().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_token_can_require_hitl_for_r0() {
    let fixture = Fixture::open("first.jsonl").await;
    let mut token = claims("session-inspect", "R0");
    token["hitl_required_tools"] = json!(["logos:coding:home:tool/session-inspect"]);
    let request = fixture.request_with(token.clone(), None, inspect());
    assert_denied(fixture.send(request).await, "hitl_required");
    let request = fixture.request_with(token, Some("inspect-receipt"), inspect());
    assert!(fixture.send(request).await.ok);
}

#[tokio::test]
async fn full_access_is_denied_when_requested_or_inherited() {
    let fixture = Fixture::open("first.jsonl").await;
    let project_id = ProjectId::new("test/project");
    fixture
        .sessions
        .set_projects(&[Project {
            project_id: project_id.clone(),
            name: "test".into(),
            paths: vec!["/fixture/repo".into()],
            remote: None,
            default_permission_mode: Some(PermissionMode::FullAccess),
            default_account: Some(AccountId::new("test-account")),
            setup_command: None,
            icon: None,
            icon_uploaded: false,
            icon_background: None,
            private_artifacts: false,
        }])
        .await;
    for command in [
        json!({"type": "session_create", "chat": true, "permission_mode": "full_access"}),
        json!({"type": "session_create", "project_id": project_id}),
        json!({"type": "session_create", "repo": "/fixture/repo"}),
    ] {
        let request = fixture.request("session-create", "R2", Some("receipt"), command);
        assert_denied(fixture.send(request).await, "full_access_denied");
    }
    assert!(fixture.sessions.sessions().await.unwrap().is_empty());
}

#[tokio::test]
async fn enabling_full_access_still_requires_a_receipt() {
    let fixture = Fixture::open("first.jsonl").await;
    let mut cfg = fixture.cfg.clone();
    cfg.allow_full_access = true;
    let verifier = DelegationVerifier::open(&cfg, &fixture.dir.0).unwrap();
    let command = json!({"type": "session_create", "chat": true, "permission_mode": "full_access"});
    let request = fixture.request("session-create", "R2", None, command.clone());
    assert_denied(
        handle_request(request, &verifier, &fixture.sessions, &fixture.shutdown).await,
        "hitl_required",
    );
    let request = fixture.request("session-create", "R2", Some("full-access"), command);
    let response = handle_request(request, &verifier, &fixture.sessions, &fixture.shutdown).await;
    let Some(FabricBridgeResult::SessionCreated {
        permission_mode, ..
    }) = response.result
    else {
        panic!("session creation failed: {:?}", response.error_code);
    };
    assert_eq!(permission_mode, "full_access");
}

#[tokio::test]
async fn delegated_create_and_archive_change_real_session_state() {
    let fixture = Fixture::open("first.jsonl").await;
    let token = claims("session-create", "R2");
    let request = fixture.request_with(token.clone(), Some(" create-receipt "), create_chat());
    let response = fixture.send(request).await;
    assert!(response.ok);
    let Some(FabricBridgeResult::SessionCreated {
        session_id,
        provider,
        permission_mode,
        delegation_jti,
        approval_receipt_id,
    }) = response.result
    else {
        panic!("expected a created session");
    };
    assert_eq!(provider, "codex");
    assert_eq!(permission_mode, "ask");
    assert_eq!(delegation_jti, token["jti"].as_str().unwrap());
    assert_eq!(approval_receipt_id, "create-receipt");
    let id = SessionId::new(&session_id);
    let journal = fixture.sessions.read_since(&id, 0, 10).await.unwrap();
    assert_eq!(journal[0].by.as_ref().unwrap().as_str(), "fabric:user:test");
    assert!(matches!(
        journal[0].body,
        EventBody::SessionCreated { chat: true, .. }
    ));

    let token = claims("session-archive", "R1");
    let request = fixture.request_with(
        token.clone(),
        None,
        json!({"type": "session_archive", "session_id": id}),
    );
    let response = fixture.send(request).await;
    assert!(response.ok);
    assert_eq!(
        response.result,
        Some(FabricBridgeResult::SessionArchived {
            session_id,
            delegation_jti: token["jti"].as_str().unwrap().to_owned(),
        })
    );
    let sessions = fixture.sessions.sessions().await.unwrap();
    assert_eq!(sessions[0].session_id, id);
    assert_eq!(sessions[0].status, SessionStatus::Archived);
}

#[tokio::test]
async fn a_receipt_can_only_be_used_once_even_after_reopening_the_ledger() {
    let fixture = Fixture::open("first.jsonl").await;
    let request = || {
        fixture.request(
            "session-create",
            "R2",
            Some("shared-receipt"),
            create_chat(),
        )
    };
    let (first, second) = tokio::join!(fixture.send(request()), fixture.send(request()));
    let rejected = match (first.ok, second.ok) {
        (true, false) => second,
        (false, true) => first,
        _ => panic!("exactly one request must succeed"),
    };
    assert_denied(rejected, "receipt_already_used");

    let verifier = DelegationVerifier::open(&fixture.cfg, &fixture.dir.0).unwrap();
    assert_denied(
        handle_request(request(), &verifier, &fixture.sessions, &fixture.shutdown).await,
        "receipt_already_used",
    );
    assert_eq!(fixture.sessions.sessions().await.unwrap().len(), 1);
    let metadata = fs::metadata(fixture.dir.0.join("fabric-bridge-receipts.db")).unwrap();
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
}

#[tokio::test]
async fn delegated_prompt_and_approval_reach_the_adapter() {
    let fixture = Fixture::open("approval.jsonl").await;
    let id = fixture.create_chat().await;
    let request = fixture.request(
        "session-prompt",
        "R2",
        Some("prompt-receipt"),
        json!({
            "type": "session_prompt", "session_id": id, "text": "Run the tests.",
        }),
    );
    assert!(matches!(
        fixture.send(request).await.result,
        Some(FabricBridgeResult::PromptAccepted { .. })
    ));
    fixture.wait_for_status(&id, SessionStatus::NeedsYou).await;
    let journal = fixture.sessions.read_since(&id, 0, 50).await.unwrap();
    let approval_id = journal
        .iter()
        .find_map(|event| match &event.body {
            EventBody::ApprovalRequested { approval_id, .. } => Some(approval_id),
            _ => None,
        })
        .unwrap();
    let request = fixture.request("session-approve", "R2", Some("approval-receipt"), json!({
        "type": "session_approve", "session_id": id, "approval_id": approval_id, "decision": "allow",
    }));
    assert!(matches!(
        fixture.send(request).await.result,
        Some(FabricBridgeResult::ApprovalAnswered { .. })
    ));
    fixture.wait_for_status(&id, SessionStatus::Idle).await;
}

#[tokio::test]
async fn delegated_interrupt_stops_a_running_turn() {
    let fixture = Fixture::open("interrupt.jsonl").await;
    let id = fixture.create_chat().await;
    let request = fixture.request(
        "session-prompt",
        "R2",
        Some("prompt-receipt"),
        json!({
            "type": "session_prompt", "session_id": id, "text": "Work forever.",
        }),
    );
    assert!(fixture.send(request).await.ok);
    fixture.wait_for_status(&id, SessionStatus::Running).await;
    let request = fixture.request(
        "session-interrupt",
        "R1",
        None,
        json!({
            "type": "session_interrupt", "session_id": id,
        }),
    );
    assert!(matches!(
        fixture.send(request).await.result,
        Some(FabricBridgeResult::SessionInterrupted { .. })
    ));
    fixture.wait_for_status(&id, SessionStatus::Idle).await;
}

async fn read_response(client: &mut BufReader<impl AsyncRead + Unpin>) -> FabricBridgeResponse {
    let mut line = String::new();
    client.read_line(&mut line).await.unwrap();
    assert!(line.ends_with('\n'));
    serde_json::from_str(&line).unwrap()
}

async fn exchange(
    client: &mut BufReader<impl AsyncRead + AsyncWrite + Unpin>,
    request: &FabricBridgeRequest,
) -> FabricBridgeResponse {
    let mut request = serde_json::to_vec(request).unwrap();
    request.push(b'\n');
    client.write_all(&request).await.unwrap();
    read_response(client).await
}

#[tokio::test]
async fn a_connection_answers_each_complete_line_and_bounds_the_input() {
    let fixture = Fixture::open("first.jsonl").await;
    let (client, server) = duplex(4096);
    let service = handle_lines(
        server,
        &fixture.verifier,
        &fixture.sessions,
        &fixture.shutdown,
    );
    let mut client = BufReader::new(client);
    let interaction = async {
        let request = fixture.request("session-inspect", "R0", None, inspect());
        assert!(exchange(&mut client, &request).await.ok);
        client
            .write_all(b"{\"request_id\":\"bad\",\"command\":{}}\n")
            .await
            .unwrap();
        let response = read_response(&mut client).await;
        assert_eq!(response.request_id, "bad");
        assert_eq!(response.error_code.as_deref(), Some("invalid_request"));
        assert!(exchange(&mut client, &request).await.ok);
        client
            .write_all(&vec![b' '; MAX_REQUEST_BYTES + 1])
            .await
            .unwrap();
        let response = read_response(&mut client).await;
        assert_eq!(response.error_code.as_deref(), Some("request_too_large"));
        assert_eq!(client.read_until(b'\n', &mut Vec::new()).await.unwrap(), 0);
    };
    let (served, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(service, interaction)
    })
    .await
    .unwrap();
    served.unwrap();
}

#[tokio::test]
async fn bind_preserves_regular_files_and_symlinks() {
    let dir = TestDir::new();
    let file = dir.0.join("regular");
    fs::write(&file, "preserve").unwrap();
    let link = dir.0.join("link");
    symlink(&file, &link).unwrap();
    for path in [&file, &link] {
        assert!(bind(path).is_err());
        assert_eq!(fs::read_to_string(path).unwrap(), "preserve");
    }
    assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
}

#[tokio::test]
async fn bind_requires_a_private_parent() {
    let dir = TestDir::new();
    fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o750)).unwrap();
    let error = bind(&dir.0.join("fabric-bridge.sock")).unwrap_err();
    assert!(error.to_string().contains("0o700"));
    assert_eq!(
        fs::metadata(&dir.0).unwrap().permissions().mode() & 0o777,
        0o750
    );
}

#[tokio::test]
async fn a_request_waiting_to_dispatch_is_refused_during_shutdown() {
    let fixture = Fixture::open("first.jsonl").await;
    fixture.shutdown.cancel();
    let request = fixture.request("session-create", "R2", Some("receipt"), create_chat());
    assert_denied(fixture.send(request).await, "shutting_down");
    assert!(fixture.sessions.sessions().await.unwrap().is_empty());
}

#[test]
fn replay_ledger_rejects_a_directory_others_can_write() {
    let dir = TestDir::new();
    fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o770)).unwrap();
    let cfg = FabricBridgeConfig {
        enabled: false,
        socket_path: None,
        trust_domain: "personal".into(),
        tenant_scope: "home".into(),
        trusted_keys: BTreeMap::new(),
        allow_full_access: false,
    };
    assert!(DelegationVerifier::open(&cfg, &dir.0).is_err());
    assert!(!dir.0.join("fabric-bridge-receipts.db").exists());
}

#[tokio::test]
async fn bound_socket_is_private_and_removed_on_shutdown() {
    let fixture = Fixture::open("first.jsonl").await;
    let parent = fixture.dir.0.join("private");
    let path = parent.join("fabric-bridge.sock");
    let listener = bind(&path).unwrap();
    assert_eq!(
        fs::metadata(parent).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(bind(&path).is_err(), "an active listener owns the path");
    let server = tokio::spawn(
        serve(
            listener,
            fixture.cfg.clone(),
            fixture.sessions.clone(),
            fixture.dir.0.clone(),
            fixture.shutdown.clone(),
        )
        .unwrap(),
    );
    let mut client = BufReader::new(UnixStream::connect(&path).await.unwrap());
    let request = fixture.request("session-inspect", "R0", None, inspect());
    assert!(exchange(&mut client, &request).await.ok);
    fixture.shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
    assert!(!path.exists());

    drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
    assert!(path.exists());
    drop(bind(&path).unwrap());
    assert!(!path.exists());
}
