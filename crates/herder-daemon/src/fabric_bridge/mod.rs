//! Optional local entry point for Fabric-delegated session commands.

mod delegation;
mod server;

#[cfg(test)]
mod tests;

use std::fs::{File, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use anyhow::ensure;
use herder_protocol::{
    AccountId, ApprovalDecision, ApprovalId, ErrorCode, PermissionMode, ProjectId, Provider,
    SessionId,
};
use jiff::Timestamp;
use nix::libc::{O_DIRECTORY, O_NOFOLLOW};
use nix::unistd::Uid;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub use server::{BridgeListener, bind, serve};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedDelegationEnvelope {
    pub token_payload_json: String,
    pub key_id: String,
    pub signature_b64: String,
    #[serde(default)]
    pub approval_receipt_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationPayload {
    pub jti: Uuid,
    pub trust_domain: String,
    pub tenant_scope: String,
    pub acting_for: String,
    pub actor_agent: String,
    pub device_id: String,
    #[serde(default)]
    pub allowed_tools: Vec<String>,
    pub risk_ceiling: BridgeRiskTier,
    #[serde(default)]
    pub hitl_required_tools: Vec<String>,
    pub expires_at: Timestamp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum BridgeRiskTier {
    R0,
    R1,
    R2,
    R3,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FabricBridgeRequest {
    pub request_id: String,
    pub delegation: SignedDelegationEnvelope,
    pub command: FabricBridgeCommand,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FabricBridgeCommand {
    SessionInspect,
    SessionCreate {
        repo: Option<String>,
        project_id: Option<ProjectId>,
        #[serde(default)]
        chat: bool,
        branch: Option<String>,
        account_id: Option<AccountId>,
        provider: Option<Provider>,
        model: Option<String>,
        permission_mode: Option<PermissionMode>,
    },
    SessionPrompt {
        session_id: SessionId,
        text: String,
    },
    SessionApprove {
        session_id: SessionId,
        approval_id: ApprovalId,
        decision: ApprovalDecision,
    },
    SessionInterrupt {
        session_id: SessionId,
    },
    SessionArchive {
        session_id: SessionId,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FabricBridgeResponse {
    pub request_id: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<FabricBridgeResult>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FabricBridgeResult {
    Inspected {
        sessions: Vec<SanitizedSessionSummary>,
        providers: Vec<SanitizedProviderStatus>,
    },
    SessionCreated {
        session_id: String,
        provider: String,
        permission_mode: String,
        delegation_jti: String,
        approval_receipt_id: String,
    },
    PromptAccepted {
        session_id: String,
        delegation_jti: String,
        approval_receipt_id: String,
    },
    ApprovalAnswered {
        session_id: String,
        approval_id: String,
        delegation_jti: String,
        approval_receipt_id: String,
    },
    SessionInterrupted {
        session_id: String,
        delegation_jti: String,
    },
    SessionArchived {
        session_id: String,
        delegation_jti: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedSessionSummary {
    pub session_id: String,
    pub provider: String,
    pub title: String,
    pub status: String,
    pub branch: Option<String>,
    pub permission_mode: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedProviderStatus {
    pub provider: String,
    pub account_count: usize,
}

#[derive(Clone, Copy, Debug, thiserror::Error)]
enum BridgeError {
    #[error("invalid bridge request")]
    InvalidRequest,
    #[error("bridge request exceeds the line size limit")]
    RequestTooLarge,
    #[error("invalid delegation signature")]
    InvalidSignature,
    #[error("invalid delegation payload")]
    InvalidToken,
    #[error("delegation has expired")]
    TokenExpired,
    #[error("delegation is outside this bridge's trust domain or tenant")]
    IsolationViolation,
    #[error("delegation does not authorize this tool and risk tier")]
    ScopeDenied,
    #[error("delegated sessions cannot be created with full access")]
    FullAccessDenied,
    #[error("this delegation requires a human approval receipt")]
    HitlRequired,
    #[error("this approval receipt has already been used")]
    ReceiptAlreadyUsed,
    #[error("the approval receipt ledger is unavailable")]
    ReceiptUnavailable,
    #[error("the fabric bridge is shutting down")]
    ShuttingDown,
    #[error("herder could not apply the session command")]
    Command(ErrorCode),
}

impl BridgeError {
    fn code(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::RequestTooLarge => "request_too_large",
            Self::InvalidSignature => "invalid_signature",
            Self::InvalidToken => "invalid_token",
            Self::TokenExpired => "token_expired",
            Self::IsolationViolation => "isolation_violation",
            Self::ScopeDenied => "scope_denied",
            Self::FullAccessDenied => "full_access_denied",
            Self::HitlRequired => "hitl_required",
            Self::ReceiptAlreadyUsed => "receipt_already_used",
            Self::ReceiptUnavailable => "receipt_unavailable",
            Self::ShuttingDown => "shutting_down",
            Self::Command(code) => match code {
                ErrorCode::BadRequest => "bad_request",
                ErrorCode::Forbidden => "forbidden",
                ErrorCode::NotFound => "not_found",
                ErrorCode::Conflict => "conflict",
                ErrorCode::Unsupported => "unsupported",
                ErrorCode::ReadOnly => "read_only",
                ErrorCode::Internal => "internal",
                ErrorCode::AssertionRequired => "assertion_required",
            },
        }
    }
}

impl FabricBridgeResponse {
    fn new(request_id: String, outcome: Result<FabricBridgeResult, BridgeError>) -> Self {
        match outcome {
            Ok(result) => Self {
                request_id,
                ok: true,
                error_code: None,
                error_message: None,
                result: Some(result),
            },
            Err(err) => Self {
                request_id,
                ok: false,
                error_code: Some(err.code().to_owned()),
                error_message: Some(err.to_string()),
                result: None,
            },
        }
    }
}

/// Opens a directory whose entries only this user can change.
fn open_owner_directory(path: &Path) -> anyhow::Result<File> {
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(O_DIRECTORY | O_NOFOLLOW)
        .open(path)?;
    let metadata = dir.metadata()?;
    ensure!(
        metadata.uid() == Uid::current().as_raw() && metadata.mode() & 0o022 == 0,
        "the directory must be owned by this user and writable only by them"
    );
    Ok(dir)
}
