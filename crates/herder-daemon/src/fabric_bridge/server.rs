use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, Permissions};
use std::future::Future;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use herder_protocol::{CommandBody, CommandResult, ErrorCode, PermissionMode, UserId};
use nix::errno::Errno;
use nix::fcntl::{FcntlArg, FdFlag, OFlag, fcntl};
use nix::sys::socket::{AddressFamily, SockFlag, SockType, UnixAddr, connect, socket};
use nix::unistd::Uid;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use super::delegation::DelegationVerifier;
use super::{
    BridgeError, FabricBridgeCommand, FabricBridgeRequest, FabricBridgeResponse,
    FabricBridgeResult, SanitizedProviderStatus, SanitizedSessionSummary, open_owner_directory,
};
use crate::config::FabricBridgeConfig;
use crate::session::SessionManager;

pub(super) const MAX_REQUEST_BYTES: usize = 256 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// A listening socket whose pathname is removed when the bridge stops.
#[derive(Debug)]
pub struct BridgeListener {
    // Unlink while the listener still owns the address, before a new bind can see it as stale.
    _file: SocketFile,
    listener: UnixListener,
}

#[derive(Debug)]
struct SocketFile {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl Drop for SocketFile {
    fn drop(&mut self) {
        if is_same_socket(&self.path, self.dev, self.ino)
            && let Err(err) = fs::remove_file(&self.path)
            && err.kind() != io::ErrorKind::NotFound
        {
            warn!("cannot remove the fabric bridge socket: {err}");
        }
    }
}

/// Binds the local bridge, replacing a stale socket at `path`.
pub fn bind(path: &Path) -> Result<BridgeListener> {
    ensure!(
        path.file_name().is_some(),
        "fabric bridge needs a socket filename"
    );
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(parent)
        .context("creating the fabric bridge socket directory")?;
    let directory =
        open_owner_directory(parent).context("opening the fabric bridge socket directory")?;
    ensure!(
        directory.metadata()?.mode() & 0o777 == 0o700,
        "the fabric bridge socket directory must have permissions 0o700"
    );
    // Serialize stale-socket checks and binding, including daemons with different data dirs.
    directory
        .try_lock()
        .context("locking the fabric bridge socket directory")?;
    remove_stale_socket(path)?;

    let listener = UnixListener::bind(path)
        .with_context(|| format!("binding the fabric bridge socket {}", path.display()))?;
    let metadata = fs::symlink_metadata(path).context("reading the bound fabric bridge socket")?;
    let file = SocketFile {
        path: path.to_owned(),
        dev: metadata.dev(),
        ino: metadata.ino(),
    };
    fs::set_permissions(path, Permissions::from_mode(0o600))
        .context("setting fabric bridge socket permissions")?;
    Ok(BridgeListener {
        listener,
        _file: file,
    })
}

fn remove_stale_socket(path: &Path) -> Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err).context("reading the existing fabric bridge socket"),
    };
    ensure!(
        metadata.file_type().is_socket() && metadata.uid() == Uid::current().as_raw(),
        "the fabric bridge socket path is occupied by a file other than this user's socket"
    );

    // A nonblocking probe avoids waiting on a live listener with a full accept queue.
    let probe = socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::empty(),
        None,
    )?;
    fcntl(&probe, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
    fcntl(&probe, FcntlArg::F_SETFL(OFlag::O_NONBLOCK))?;
    let address = UnixAddr::new(path)?;
    match connect(probe.as_raw_fd(), &address) {
        Err(Errno::ECONNREFUSED) => {}
        Err(Errno::ENOENT) => return Ok(()),
        _ => bail!("the fabric bridge socket may already have a listener"),
    }
    ensure!(
        is_same_socket(path, metadata.dev(), metadata.ino()),
        "the fabric bridge socket changed during startup"
    );
    fs::remove_file(path).context("removing the stale fabric bridge socket")
}

fn is_same_socket(path: &Path, dev: u64, ino: u64) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| {
        metadata.file_type().is_socket() && metadata.dev() == dev && metadata.ino() == ino
    })
}

/// Opens the receipt ledger before starting the bridge and returns its serving future.
pub fn serve(
    listener: BridgeListener,
    config: FabricBridgeConfig,
    sessions: SessionManager,
    data_dir: PathBuf,
    shutdown: CancellationToken,
) -> Result<impl Future<Output = ()>> {
    let verifier = Arc::new(DelegationVerifier::open(&config, &data_dir)?);
    Ok(async move {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                Some(ended) = connections.join_next(), if !connections.is_empty() => {
                    if let Err(err) = ended {
                        warn!("fabric bridge connection task failed: {err}");
                    }
                }
                accepted = listener.listener.accept() => match accepted {
                    Ok((stream, _)) => {
                        let verifier = Arc::clone(&verifier);
                        let sessions = sessions.clone();
                        let shutdown = shutdown.clone();
                        connections.spawn(async move {
                            if let Err(err) = handle_connection(stream, &verifier, &sessions, &shutdown).await {
                                debug!("fabric bridge connection closed: {err:#}");
                            }
                        });
                    }
                    Err(err) => {
                        warn!("cannot accept a fabric bridge connection: {err}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        }
        drop(listener);
        let drain = async { while connections.join_next().await.is_some() {} };
        if timeout(SHUTDOWN_GRACE, drain).await.is_err() {
            warn!("fabric bridge connections did not finish before shutdown");
            connections.shutdown().await;
        }
    })
}

async fn handle_connection(
    stream: UnixStream,
    verifier: &DelegationVerifier,
    sessions: &SessionManager,
    shutdown: &CancellationToken,
) -> Result<()> {
    let cred = stream
        .peer_cred()
        .context("reading fabric bridge peer credentials")?;
    ensure!(
        cred.uid() == Uid::current().as_raw(),
        "untrusted fabric bridge peer UID"
    );
    handle_lines(stream, verifier, sessions, shutdown).await
}

pub(super) async fn handle_lines(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    verifier: &DelegationVerifier,
    sessions: &SessionManager,
    shutdown: &CancellationToken,
) -> Result<()> {
    let mut stream = BufReader::new(stream);
    let mut line = Vec::new();
    loop {
        line.clear();
        let incoming = async {
            (&mut stream)
                .take((MAX_REQUEST_BYTES + 1) as u64)
                .read_until(b'\n', &mut line)
                .await
        };
        let count = tokio::select! {
            biased;
            () = shutdown.cancelled() => return Ok(()),
            result = timeout(IO_TIMEOUT, incoming) => result.context("reading the bridge request line")??,
        };
        if count == 0 {
            return Ok(());
        }

        let close = count > MAX_REQUEST_BYTES || !line.ends_with(b"\n");
        let response = if count > MAX_REQUEST_BYTES {
            FabricBridgeResponse::new(String::new(), Err(BridgeError::RequestTooLarge))
        } else if close {
            FabricBridgeResponse::new(String::new(), Err(BridgeError::InvalidRequest))
        } else {
            match serde_json::from_slice(&line) {
                Ok(request) => handle_request(request, verifier, sessions, shutdown).await,
                Err(_) => {
                    #[derive(Deserialize)]
                    struct RequestId {
                        request_id: String,
                    }

                    let id = serde_json::from_slice::<RequestId>(&line)
                        .map(|header| header.request_id)
                        .unwrap_or_default();
                    FabricBridgeResponse::new(id, Err(BridgeError::InvalidRequest))
                }
            }
        };
        let mut bytes = serde_json::to_vec(&response)?;
        bytes.push(b'\n');
        timeout(IO_TIMEOUT, stream.write_all(&bytes))
            .await
            .context("writing the bridge response line")??;
        if close {
            return Ok(());
        }
    }
}

pub(super) async fn handle_request(
    request: FabricBridgeRequest,
    verifier: &DelegationVerifier,
    sessions: &SessionManager,
    shutdown: &CancellationToken,
) -> FabricBridgeResponse {
    let FabricBridgeRequest {
        request_id,
        delegation,
        mut command,
    } = request;
    let outcome = async {
        let (payload, receipt) = verifier.authorize(&delegation, &command)?;
        if let FabricBridgeCommand::SessionCreate {
            repo,
            project_id,
            chat,
            permission_mode: mode @ None,
            ..
        } = &mut command
        {
            let resolved = if *chat {
                PermissionMode::Ask
            } else {
                sessions
                    .default_session_permission_mode(repo.clone(), project_id.clone())
                    .map_err(|err| BridgeError::Command(err.code))?
            };
            verifier.check_create_permission(resolved)?;
            // Pin this mode so a concurrent project setting change cannot invalidate the check.
            *mode = Some(resolved);
        }
        if let Some(id) = receipt {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => return Err(BridgeError::ShuttingDown),
                result = verifier.consume_receipt(id) => result?,
            }
        }
        if shutdown.is_cancelled() {
            return Err(BridgeError::ShuttingDown);
        }
        dispatch(
            sessions,
            UserId::new(format!("fabric:{}", payload.acting_for)),
            command,
            payload.jti.to_string(),
            receipt.unwrap_or_default().to_owned(),
        )
        .await
    }
    .await;
    FabricBridgeResponse::new(request_id, outcome)
}

async fn dispatch(
    sessions: &SessionManager,
    by: UserId,
    command: FabricBridgeCommand,
    delegation_jti: String,
    approval_receipt_id: String,
) -> Result<FabricBridgeResult, BridgeError> {
    use FabricBridgeCommand::*;
    use FabricBridgeResult::*;
    match command {
        SessionInspect => inspect(sessions).await,
        SessionCreate {
            repo,
            project_id,
            chat,
            branch,
            account_id,
            provider,
            model,
            permission_mode,
        } => {
            let command = CommandBody::CreateSession {
                repo,
                project_id,
                chat,
                branch,
                account_id,
                provider,
                model,
                permission_mode,
                failover_pin: None,
            };
            let CommandResult::SessionCreated { session_id } = apply(sessions, by, command).await?
            else {
                return Err(BridgeError::Command(ErrorCode::Internal));
            };
            let created = sessions
                .session_state(session_id.clone())
                .await
                .ok()
                .flatten()
                .ok_or(BridgeError::Command(ErrorCode::Internal))?;
            Ok(SessionCreated {
                session_id: session_id.to_string(),
                provider: created.provider.as_str().to_owned(),
                permission_mode: wire_name(created.permission_mode),
                delegation_jti,
                approval_receipt_id,
            })
        }
        SessionPrompt { session_id, text } => {
            let command = CommandBody::SendPrompt {
                session_id: session_id.clone(),
                text,
                images: Vec::new(),
                files: Vec::new(),
            };
            apply(sessions, by, command).await?;
            Ok(PromptAccepted {
                session_id: session_id.to_string(),
                delegation_jti,
                approval_receipt_id,
            })
        }
        SessionApprove {
            session_id,
            approval_id,
            decision,
        } => {
            let command = CommandBody::AnswerApproval {
                session_id: session_id.clone(),
                approval_id: approval_id.clone(),
                decision,
            };
            apply(sessions, by, command).await?;
            Ok(ApprovalAnswered {
                session_id: session_id.to_string(),
                approval_id: approval_id.to_string(),
                delegation_jti,
                approval_receipt_id,
            })
        }
        SessionInterrupt { session_id } => {
            apply(
                sessions,
                by,
                CommandBody::Interrupt {
                    session_id: session_id.clone(),
                },
            )
            .await?;
            Ok(SessionInterrupted {
                session_id: session_id.to_string(),
                delegation_jti,
            })
        }
        SessionArchive { session_id } => {
            apply(
                sessions,
                by,
                CommandBody::ArchiveSession {
                    session_id: session_id.clone(),
                },
            )
            .await?;
            Ok(SessionArchived {
                session_id: session_id.to_string(),
                delegation_jti,
            })
        }
    }
}

async fn apply(
    sessions: &SessionManager,
    by: UserId,
    command: CommandBody,
) -> Result<CommandResult, BridgeError> {
    // Only the code crosses the bridge. Native error messages can contain host or provider data.
    sessions
        .handle(by, command)
        .await
        .map_err(|err| BridgeError::Command(err.code))
}

async fn inspect(manager: &SessionManager) -> Result<FabricBridgeResult, BridgeError> {
    let sessions = manager
        .session_states()
        .await
        .map_err(|_| BridgeError::Command(ErrorCode::Internal))?
        .into_iter()
        .map(|session| SanitizedSessionSummary {
            session_id: session.session_id.to_string(),
            provider: session.provider.as_str().to_owned(),
            title: session.title.unwrap_or_default(),
            status: wire_name(session.status),
            branch: session.branch,
            permission_mode: wire_name(session.permission_mode),
        })
        .collect();
    let mut counts = BTreeMap::new();
    for account in manager.accounts() {
        *counts
            .entry(account.provider.as_str().to_owned())
            .or_default() += 1;
    }
    let providers = counts
        .into_iter()
        .map(|(provider, account_count)| SanitizedProviderStatus {
            provider,
            account_count,
        })
        .collect();
    Ok(FabricBridgeResult::Inspected {
        sessions,
        providers,
    })
}

fn wire_name(value: impl Serialize) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(name)) => name,
        _ => "unknown".to_owned(),
    }
}
