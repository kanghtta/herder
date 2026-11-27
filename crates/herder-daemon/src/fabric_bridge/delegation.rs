use std::collections::BTreeMap;
use std::fs::{OpenOptions, Permissions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use herder_protocol::PermissionMode;
use jiff::Timestamp;
use nix::libc::{O_NOFOLLOW, O_NONBLOCK};
use nix::unistd::Uid;
use ring::{digest, signature};
use rusqlite::{Connection, OpenFlags};

use super::{
    BridgeError, BridgeRiskTier, DelegationPayload, FabricBridgeCommand, SignedDelegationEnvelope,
    open_owner_directory,
};
use crate::config::FabricBridgeConfig;

const SIGNATURE_PREFIX: &[u8] = b"logos:delegation:v1:";

pub(super) struct DelegationVerifier {
    trust_domain: String,
    tenant_scope: String,
    allow_full_access: bool,
    verifying_keys: BTreeMap<String, [u8; 32]>,
    receipts: Arc<Mutex<Connection>>,
}

impl DelegationVerifier {
    pub(super) fn open(cfg: &FabricBridgeConfig, data_dir: &Path) -> Result<Self> {
        let verifying_keys = cfg.verifying_keys()?;
        open_owner_directory(data_dir).context("checking the fabric bridge receipt directory")?;
        let receipts = open_receipts(&data_dir.join("fabric-bridge-receipts.db"))
            .context("opening the fabric bridge approval receipt ledger")?;
        Ok(Self {
            trust_domain: cfg.trust_domain.clone(),
            tenant_scope: cfg.tenant_scope.clone(),
            allow_full_access: cfg.allow_full_access,
            verifying_keys,
            receipts: Arc::new(Mutex::new(receipts)),
        })
    }

    pub(super) fn authorize<'a>(
        &self,
        envelope: &'a SignedDelegationEnvelope,
        command: &FabricBridgeCommand,
    ) -> Result<(DelegationPayload, Option<&'a str>), BridgeError> {
        let invalid = BridgeError::InvalidSignature;
        let key_bytes = self.verifying_keys.get(&envelope.key_id).ok_or(invalid)?;
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(&envelope.signature_b64)
            .map_err(|_| invalid)?;
        let signed_bytes = [SIGNATURE_PREFIX, envelope.token_payload_json.as_bytes()].concat();
        signature::UnparsedPublicKey::new(&signature::ED25519, key_bytes)
            .verify(&signed_bytes, &sig_bytes)
            .map_err(|_| invalid)?;
        let payload: DelegationPayload = serde_json::from_str(&envelope.token_payload_json)
            .map_err(|_| BridgeError::InvalidToken)?;
        if Timestamp::now() >= payload.expires_at {
            return Err(BridgeError::TokenExpired);
        }
        if payload.trust_domain != self.trust_domain || payload.tenant_scope != self.tenant_scope {
            return Err(BridgeError::IsolationViolation);
        }

        let (tool_slug, required_tier) = command.tool();
        let urn = format!("logos:coding:{}:tool/{tool_slug}", self.tenant_scope);
        if !payload.allowed_tools.contains(&urn) || payload.risk_ceiling < required_tier {
            return Err(BridgeError::ScopeDenied);
        }
        if let FabricBridgeCommand::SessionCreate {
            permission_mode: Some(mode),
            ..
        } = command
        {
            self.check_create_permission(*mode)?;
        }

        let receipt =
            if required_tier >= BridgeRiskTier::R2 || payload.hitl_required_tools.contains(&urn) {
                let id = envelope
                    .approval_receipt_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|id| !id.is_empty())
                    .ok_or(BridgeError::HitlRequired)?;
                Some(id)
            } else {
                None
            };
        Ok((payload, receipt))
    }

    pub(super) fn check_create_permission(&self, mode: PermissionMode) -> Result<(), BridgeError> {
        if mode == PermissionMode::FullAccess && !self.allow_full_access {
            return Err(BridgeError::FullAccessDenied);
        }
        Ok(())
    }

    /// Reserve the receipt before dispatch so concurrent calls and retries cannot both use it.
    pub(super) async fn consume_receipt(&self, id: &str) -> Result<(), BridgeError> {
        let hash = digest::digest(&digest::SHA256, id.as_bytes());
        let receipts = Arc::clone(&self.receipts);
        let inserted = tokio::task::spawn_blocking(move || {
            let db = receipts
                .lock()
                .map_err(|_| BridgeError::ReceiptUnavailable)?;
            db.execute(
                "INSERT INTO used_receipts (hash) VALUES (?1) ON CONFLICT (hash) DO NOTHING",
                [hash.as_ref()],
            )
            .map_err(|_| BridgeError::ReceiptUnavailable)
        })
        .await
        .map_err(|_| BridgeError::ReceiptUnavailable)??;
        if inserted == 0 {
            return Err(BridgeError::ReceiptAlreadyUsed);
        }
        Ok(())
    }
}

impl FabricBridgeCommand {
    fn tool(&self) -> (&'static str, BridgeRiskTier) {
        use BridgeRiskTier::{R0, R1, R2};
        match self {
            Self::SessionInspect => ("session-inspect", R0),
            Self::SessionCreate { .. } => ("session-create", R2),
            Self::SessionPrompt { .. } => ("session-prompt", R2),
            Self::SessionApprove { .. } => ("session-approve", R2),
            Self::SessionInterrupt { .. } => ("session-interrupt", R1),
            Self::SessionArchive { .. } => ("session-archive", R1),
        }
    }
}

fn open_receipts(path: &Path) -> Result<Connection> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.uid() == Uid::current().as_raw() && metadata.nlink() == 1,
        "the receipt ledger must be a regular file owned solely by this user"
    );
    file.set_permissions(Permissions::from_mode(0o600))?;
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.execute_batch(
        "PRAGMA synchronous = FULL;
         CREATE TABLE IF NOT EXISTS used_receipts (hash BLOB NOT NULL PRIMARY KEY);",
    )?;
    Ok(db)
}
