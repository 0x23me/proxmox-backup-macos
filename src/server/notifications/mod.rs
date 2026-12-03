use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Error, bail, format_err};
use const_format::concatcp;
use nix::fcntl::{OFlag, RenameFlags};
use nix::sys::stat::Mode;
use nix::unistd::{Gid, Uid};

use proxmox_notify::context::pbs::PBSContext;
use proxmox_notify::queue::{QueueConsumer, QueueSubmitter, QueueWorker};
use proxmox_notify::{Context, EmailRecipient, Notification, Recipient, Severity};
use proxmox_schema::ApiType;
use proxmox_uuid::Uuid;

use crate::tape::TapeNotificationMode;
use pbs_api_types::{
    APTUpdateInfo, DataStoreConfig, DatastoreNotify, GarbageCollectionStatus, NotificationMode,
    Notify, SyncJobConfig, TapeBackupJobSetup, User, Userid, VerificationJobConfig,
};

const NOTIFICATION_BASE_DIR: &str =
    concatcp!(pbs_buildcfg::PROXMOX_BACKUP_STATE_DIR, "/notifications");
const QUEUE_DIR_NAME: &str = "queue";
const QUEUE_DIR: &str = concatcp!(NOTIFICATION_BASE_DIR, "/", QUEUE_DIR_NAME);

const DIR_OPEN_FLAGS: OFlag = OFlag::O_RDONLY
    .union(OFlag::O_DIRECTORY)
    .union(OFlag::O_NOFOLLOW)
    .union(OFlag::O_CLOEXEC);

mod template_data;

use template_data::{
    AcmeErrTemplateData, CommonData, DatastoreThresholdExceededTemplateData, GcErrTemplateData,
    GcOkTemplateData, PackageUpdatesTemplateData, PruneErrTemplateData, PruneOkTemplateData,
    SyncErrTemplateData, SyncOkTemplateData, TapeBackupErrTemplateData, TapeBackupOkTemplateData,
    TapeLoadTemplateData, VerifyErrTemplateData, VerifyOkTemplateData,
};

static CONTEXT: OnceLock<Context> = OnceLock::new();

/// Get a reference to the static notification context for PBS.
pub fn context() -> &'static Context {
    CONTEXT.get_or_init(|| Context::new(PBSContext))
}

/// Creates directories used for queuing notifications.
pub fn create_notification_dirs() -> Result<(), Error> {
    let backup_user = proxmox_product_config::get_api_user();
    let priv_user = proxmox_product_config::get_priv_user();

    ensure_notification_dirs(
        Path::new(NOTIFICATION_BASE_DIR),
        priv_user.uid,
        backup_user.uid,
        backup_user.gid,
    )
}

/// Ensure the notification base directory and its queue subdirectory exist with the expected
/// ownership and mode.
///
/// The queue is writable by anybody in the `backup` group, and the sticky bit keeps them from
/// removing or replacing each other's notifications. Both the state directory and the notification
/// base directory belong to the backup user, so each directory is opened without following
/// symlinks and modified through that handle.
fn ensure_notification_dirs(
    base_dir_path: &Path,
    priv_uid: Uid,
    backup_uid: Uid,
    backup_gid: Gid,
) -> Result<(), Error> {
    let base_created = match nix::unistd::mkdir(base_dir_path, Mode::from_bits_truncate(0o755)) {
        Ok(()) => true,
        Err(nix::errno::Errno::EEXIST) => false,
        Err(err) => bail!("unable to create {} - {err}", base_dir_path.display()),
    };

    let base_dir = proxmox_sys::fd::open(base_dir_path, DIR_OPEN_FLAGS, Mode::empty())
        .map_err(|err| format_err!("unable to open {} - {err}", base_dir_path.display()))?;

    if base_created {
        nix::unistd::fchown(base_dir.as_raw_fd(), Some(backup_uid), Some(backup_gid)).map_err(
            |err| format_err!("unable to set owner of {} - {err}", base_dir_path.display()),
        )?;
    }

    ensure_queue_dir(
        &base_dir,
        &base_dir_path.join(QUEUE_DIR_NAME),
        priv_uid,
        backup_gid,
    )
}

fn ensure_queue_dir(
    base_dir: &OwnedFd,
    queue_dir_path: &Path,
    uid: Uid,
    gid: Gid,
) -> Result<(), Error> {
    const QUEUE_DIR_MODE: u32 = 0o3770;

    let created = match nix::sys::stat::mkdirat(
        Some(base_dir.as_raw_fd()),
        QUEUE_DIR_NAME,
        Mode::from_bits_truncate(0o700),
    ) {
        Ok(()) => true,
        Err(nix::errno::Errno::EEXIST) => false,
        Err(err) => bail!("unable to create {} - {err}", queue_dir_path.display()),
    };

    let dir = proxmox_sys::fd::openat(base_dir, QUEUE_DIR_NAME, DIR_OPEN_FLAGS, Mode::empty())
        .map_err(|err| format_err!("unable to open {} - {err}", queue_dir_path.display()))?;
    let stat = nix::sys::stat::fstat(dir.as_raw_fd())?;

    let wrong_owner = stat.st_uid != uid.as_raw() || stat.st_gid != gid.as_raw();
    let wrong_mode = (stat.st_mode & 0o7777) != QUEUE_DIR_MODE;

    if !created && (wrong_owner || wrong_mode) {
        log::warn!(
            "fixing unexpected owner or mode of {}",
            queue_dir_path.display()
        );
    }

    if wrong_owner {
        nix::unistd::fchown(dir.as_raw_fd(), Some(uid), Some(gid)).map_err(|err| {
            format_err!(
                "unable to set owner of {} - {err}",
                queue_dir_path.display()
            )
        })?;
    }

    // Set the mode after the owner, as changing the owner can clear the setgid bit.
    if wrong_owner || wrong_mode {
        nix::sys::stat::fchmod(dir.as_raw_fd(), Mode::from_bits_truncate(QUEUE_DIR_MODE)).map_err(
            |err| format_err!("unable to set mode of {} - {err}", queue_dir_path.display()),
        )?;
    }

    Ok(())
}

/// Worker task to periodically send any queued notifications.
pub async fn notification_worker() {
    let consumer = QueueConsumer::new(QUEUE_DIR);

    let worker = QueueWorker::builder(context().clone(), consumer)
        .interval(Duration::from_secs(5))
        .retry_attempts(2)
        .build();

    tokio::select! {
        _ = worker.run() => {}
        _ = migrate_leftover_notifications_loop() => {}
    }
}

/// Periodically move notifications from the old spool directory to the new queue.
///
/// After an upgrade, proxy processes running the old binary keep spooling notifications there
/// until all of their worker tasks have finished, so checking only at startup is not enough.
///
/// FIXME: MAJOR VERSION: Remove
async fn migrate_leftover_notifications_loop() {
    loop {
        match tokio::task::spawn_blocking(migrate_leftover_notifications).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => log::error!("failed to migrate notifications: {err:#}"),
            Err(err) => log::error!("notification migration task failed: {err}"),
        }

        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}

/// Move any left-over notifications from the old spool directory at
/// /var/lib/proxmox-backup/notifications to the new queue
/// at /var/lib/proxmox-backup/notifications/queue
fn migrate_leftover_notifications() -> Result<(), Error> {
    migrate_leftover_notifications_in(
        Path::new(NOTIFICATION_BASE_DIR),
        proxmox_product_config::get_priv_user().uid,
    )
}

fn migrate_leftover_notifications_in(
    base_dir_path: &Path,
    expected_queue_uid: Uid,
) -> Result<(), Error> {
    // Open the spool directory and the queue subdirectory without following symlinks, as both
    // reside in backup-owned parent directories.
    let mut base_dir = nix::dir::Dir::open(base_dir_path, DIR_OPEN_FLAGS, Mode::empty())
        .map_err(|err| format_err!("unable to open {} - {err}", base_dir_path.display()))?;

    let queue_dir_path = base_dir_path.join(QUEUE_DIR_NAME);
    let queue_dir =
        proxmox_sys::fd::openat(&base_dir, QUEUE_DIR_NAME, DIR_OPEN_FLAGS, Mode::empty())
            .map_err(|err| format_err!("unable to open {} - {err}", queue_dir_path.display()))?;

    let queue_stat = nix::sys::stat::fstat(queue_dir.as_raw_fd())?;
    if queue_stat.st_uid != expected_queue_uid.as_raw() {
        bail!(
            "refusing to migrate notifications into {}: unexpected owner uid {}",
            queue_dir_path.display(),
            queue_stat.st_uid,
        );
    }

    let base_fd = base_dir.as_raw_fd();
    let queue_fd = queue_dir.as_raw_fd();
    let mut migrated = false;

    for entry in base_dir.iter().flatten() {
        let Ok(file_name) = entry.file_name().to_str() else {
            continue;
        };

        let Some((name, ext)) = file_name.split_once('.') else {
            continue;
        };

        if ext != "json" {
            continue;
        }

        let Ok(uuid) = Uuid::parse_str(name) else {
            continue;
        };

        let target_name = format!("notification-{uuid}");

        // The file is not read here, as the backup user owns the spool directory and could have
        // put a symlink or a FIFO there. The queue worker opens queued files safely and sets aside
        // those that are not valid notifications.
        //
        // Use renameat2 with RENAME_NOREPLACE on the open directory descriptors to stay atomic,
        // avoid following symlinks in intermediate directories, and never overwrite an existing
        // queued notification.
        match nix::fcntl::renameat2(
            Some(base_fd),
            entry.file_name(),
            Some(queue_fd),
            target_name.as_str(),
            RenameFlags::RENAME_NOREPLACE,
        ) {
            Ok(()) => {
                migrated = true;
                log::info!("moved notification {uuid} to new notification queue");
            }
            Err(err) => {
                log::error!(
                    "failed to migrate notification at '{p}' to new queue: {err:#}",
                    p = base_dir_path.join(file_name).display()
                );
            }
        }
    }

    if migrated {
        for (fd, dir_path) in [
            (queue_fd, queue_dir_path.as_path()),
            (base_fd, base_dir_path),
        ] {
            if let Err(err) = nix::unistd::fsync(fd) {
                if err != nix::errno::Errno::EINVAL {
                    log::warn!(
                        "failed to fsync {} after migrating notifications: {err}",
                        dir_path.display()
                    );
                }
            }
        }
    }

    Ok(())
}

fn send_notification(notification: Notification) -> Result<(), Error> {
    let writer = QueueSubmitter::new(QUEUE_DIR);

    writer.submit(&notification)?;
    Ok(())
}

/// Summary of a successful Tape Job
#[derive(Default)]
pub struct TapeBackupJobSummary {
    /// The list of snaphots backed up
    pub snapshot_list: Vec<String>,
    /// The total time of the backup job
    pub duration: std::time::Duration,
    /// The labels of the used tapes of the backup job
    pub used_tapes: Option<Vec<String>>,
}

pub fn send_gc_status(
    datastore: &str,
    status: &GarbageCollectionStatus,
    result: &Result<(), Error>,
) -> Result<(), Error> {
    let Some(recipient) =
        datastore_notification_recipient(datastore, |n| n.gc, Notify::Always, result.is_ok())
    else {
        return Ok(());
    };

    let builder = match result {
        Ok(()) => {
            let template_data = GcOkTemplateData::new(datastore.to_string(), status);
            Notification::template_builder("gc-ok", serde_json::to_value(template_data)?)
                .severity(Severity::Info)
        }
        Err(err) => {
            let template_data = GcErrTemplateData::new(datastore.to_string(), format!("{err:#}"));
            Notification::template_builder("gc-err", serde_json::to_value(template_data)?)
                .severity(Severity::Error)
        }
    };

    let notification = builder
        .field("type", "gc")
        .field("datastore", datastore)
        .field("hostname", proxmox_sys::nodename())
        .recipient(recipient)
        .build()?;

    send_notification(notification)?;

    Ok(())
}

pub fn send_verify_status(
    job: VerificationJobConfig,
    result: &Result<Vec<String>, Error>,
) -> Result<(), Error> {
    // Failed snapshots are reported via `Ok`, but still count as an error for the notify setting.
    let is_ok = matches!(result, Ok(errors) if errors.is_empty());

    let Some(recipient) =
        datastore_notification_recipient(&job.store, |n| n.verify, Notify::Always, is_ok)
    else {
        return Ok(());
    };

    let builder = match result {
        Err(_) => {
            // aborted job - do not send any notification
            return Ok(());
        }
        Ok(errors) if errors.is_empty() => {
            let template_data = VerifyOkTemplateData {
                common: CommonData::new(),
                datastore: job.store.clone(),
                job_id: job.id.clone(),
            };
            Notification::template_builder("verify-ok", serde_json::to_value(template_data)?)
                .severity(Severity::Info)
        }
        Ok(errors) => {
            let template_data = VerifyErrTemplateData {
                common: CommonData::new(),
                datastore: job.store.clone(),
                job_id: job.id.clone(),
                failed_snapshot_list: errors.clone(),
            };
            Notification::template_builder("verify-err", serde_json::to_value(template_data)?)
                .severity(Severity::Error)
        }
    };

    let notification = builder
        .field("type", "verify")
        .field("job-id", job.id)
        .field("datastore", job.store)
        .field("hostname", proxmox_sys::nodename())
        .recipient(recipient)
        .build()?;

    send_notification(notification)?;

    Ok(())
}

pub fn send_prune_status(
    store: &str,
    jobname: &str,
    result: &Result<(), Error>,
) -> Result<(), Error> {
    let Some(recipient) =
        datastore_notification_recipient(store, |n| n.prune, Notify::Error, result.is_ok())
    else {
        return Ok(());
    };

    let builder = match result {
        Ok(()) => {
            let template_data = PruneOkTemplateData {
                common: CommonData::new(),
                datastore: store.to_string(),
                job_id: jobname.to_string(),
            };

            Notification::template_builder("prune-ok", serde_json::to_value(template_data)?)
                .severity(Severity::Info)
        }
        Err(err) => {
            let template_data = PruneErrTemplateData {
                common: CommonData::new(),
                datastore: store.to_string(),
                job_id: jobname.to_string(),
                error: format!("{err:#}"),
            };

            Notification::template_builder("prune-err", serde_json::to_value(template_data)?)
                .severity(Severity::Error)
        }
    };

    let notification = builder
        .field("type", "prune")
        .field("job-id", jobname)
        .field("datastore", store)
        .field("hostname", proxmox_sys::nodename())
        .recipient(recipient)
        .build()?;

    send_notification(notification)?;

    Ok(())
}

pub fn send_sync_status(job: &SyncJobConfig, result: &Result<(), Error>) -> Result<(), Error> {
    let Some(recipient) =
        datastore_notification_recipient(&job.store, |n| n.sync, Notify::Always, result.is_ok())
    else {
        return Ok(());
    };

    let builder = match result {
        Ok(()) => {
            let template_data = SyncOkTemplateData {
                common: CommonData::new(),
                datastore: job.store.clone(),
                job_id: job.id.clone(),
                remote: job.remote.clone(),
                remote_datastore: job.remote_store.clone(),
            };
            Notification::template_builder("sync-ok", serde_json::to_value(template_data)?)
                .severity(Severity::Info)
        }
        Err(err) => {
            let template_data = SyncErrTemplateData {
                common: CommonData::new(),
                datastore: job.store.clone(),
                job_id: job.id.clone(),
                remote: job.remote.clone(),
                remote_datastore: job.remote_store.clone(),
                error: format!("{err:#}"),
            };
            Notification::template_builder("sync-err", serde_json::to_value(template_data)?)
                .severity(Severity::Error)
        }
    };

    let notification = builder
        .field("type", "sync")
        .field("job-id", &job.id)
        .field("datastore", &job.store)
        .field("hostname", proxmox_sys::nodename())
        .recipient(recipient)
        .build()?;

    send_notification(notification)?;

    Ok(())
}

pub fn send_tape_backup_status(
    id: Option<&str>,
    job: &TapeBackupJobSetup,
    result: &Result<(), Error>,
    summary: TapeBackupJobSummary,
) -> Result<(), Error> {
    let Some(recipient) = tape_notification_recipient(&TapeNotificationMode::from(job)) else {
        return Ok(());
    };

    let duration = summary.duration.as_secs();

    let mut builder = match result {
        Ok(()) => {
            let template_data = TapeBackupOkTemplateData {
                common: CommonData::new(),
                datastore: job.store.clone(),
                job_id: id.map(|id| id.into()),
                job_duration: duration,
                tape_pool: job.pool.clone(),
                tape_drive: job.drive.clone(),
                used_tapes_list: summary.used_tapes.unwrap_or_default(),
                snapshot_list: summary.snapshot_list,
            };

            Notification::template_builder("tape-backup-ok", serde_json::to_value(template_data)?)
                .severity(Severity::Info)
        }
        Err(err) => {
            let template_data = TapeBackupErrTemplateData {
                common: CommonData::new(),
                datastore: job.store.clone(),
                job_id: id.map(|id| id.into()),
                job_duration: duration,
                tape_pool: job.pool.clone(),
                tape_drive: job.drive.clone(),
                used_tapes_list: summary.used_tapes.unwrap_or_default(),
                snapshot_list: summary.snapshot_list,
                error: format!("{err:#}"),
            };

            Notification::template_builder("tape-backup-err", serde_json::to_value(template_data)?)
                .severity(Severity::Error)
        }
    };

    if let Some(id) = id {
        builder = builder.field("job-id", id);
    }

    let notification = builder
        .field("type", "tape-backup")
        .field("datastore", &job.store)
        .field("media-pool", &job.pool)
        .field("hostname", proxmox_sys::nodename())
        .recipient(recipient)
        .build()?;

    send_notification(notification)?;

    Ok(())
}

/// Send email to a person to request a manual media change
pub fn send_load_media_notification(
    mode: &TapeNotificationMode,
    changer: bool,
    device: &str,
    label_text: &str,
    reason: Option<String>,
) -> Result<(), Error> {
    let Some(recipient) = tape_notification_recipient(mode) else {
        return Ok(());
    };

    let device_type = if changer { "changer" } else { "drive" };

    let template_data = TapeLoadTemplateData {
        common: CommonData::new(),
        load_reason: reason,
        tape_drive: device.into(),
        drive_type: device_type.into(),
        drive_is_changer: changer,
        tape_label: label_text.into(),
    };

    let notification =
        Notification::template_builder("tape-load", serde_json::to_value(template_data)?)
            .severity(Severity::Notice)
            .field("type", "tape-load")
            .field("hostname", proxmox_sys::nodename())
            .recipient(recipient)
            .build()?;

    send_notification(notification)?;

    Ok(())
}

pub fn send_updates_available(updates: &[&APTUpdateInfo]) -> Result<(), Error> {
    let template_data = PackageUpdatesTemplateData::new(updates);

    let notification =
        Notification::template_builder("package-updates", serde_json::to_value(template_data)?)
            .severity(Severity::Info)
            .field("type", "package-updates")
            .field("hostname", proxmox_sys::nodename())
            .build()?;

    send_notification(notification)?;
    Ok(())
}

/// send email on certificate renewal failure.
pub fn send_certificate_renewal_mail(result: &Result<(), Error>) -> Result<(), Error> {
    let error: String = match result {
        Err(e) => format!("{e:#}"),
        _ => return Ok(()),
    };

    let template_data = AcmeErrTemplateData {
        common: CommonData::new(),
        error,
    };

    let notification =
        Notification::template_builder("acme-err", serde_json::to_value(template_data)?)
            .severity(Severity::Error)
            .field("type", "acme")
            .field("hostname", proxmox_sys::nodename())
            .build()?;

    send_notification(notification)?;
    Ok(())
}

/// Send notification if datastore values are exceeding the set threshold limit.
pub fn send_datastore_threshold_exceeded(
    datastore: &str,
    threshold: &str,
    limit: u64,
    value: u64,
) -> Result<(), Error> {
    let is_traffic = threshold == "uploaded" || threshold == "downloaded";
    let template_data = DatastoreThresholdExceededTemplateData::new(
        datastore.to_string(),
        threshold.to_string(),
        limit,
        value,
        is_traffic,
    );

    let notification =
        Notification::template_builder("thresholds-exceeded", serde_json::to_value(template_data)?)
            .severity(Severity::Warning)
            .field("type", "thresholds")
            .field("datastore", datastore)
            .field("hostname", proxmox_sys::nodename())
            .build()?;

    send_notification(notification)?;
    Ok(())
}

/// Lookup users email address
pub fn lookup_user_email(userid: &Userid) -> Option<String> {
    if let Ok(user_config) = pbs_config::user::cached_config() {
        if let Ok(user) = user_config.lookup::<User>("user", userid.as_str()) {
            return user.email;
        }
    }

    None
}

/// Determine the recipient for a datastore-related notification.
///
/// Returns `None` if no notification should be sent, either because the legacy notify
/// settings of the datastore suppress it or because the notify user has no email address.
fn datastore_notification_recipient(
    store: &str,
    notify_setting: fn(&DatastoreNotify) -> Option<Notify>,
    default: Notify,
    is_ok: bool,
) -> Option<Recipient> {
    let (email, notify, mode) = lookup_datastore_notify_settings(store);

    match mode {
        NotificationMode::LegacySendmail => {
            let notify = notify_setting(&notify).unwrap_or(default);

            if notify == Notify::Never || (is_ok && notify == Notify::Error) {
                return None;
            }

            email.map(|email| {
                Recipient::Email(EmailRecipient {
                    mailto: vec![email],
                    ..Default::default()
                })
            })
        }
        NotificationMode::NotificationSystem => Some(Recipient::Matcher),
    }
}

/// Determine the recipient for a tape-related notification.
///
/// Returns `None` if no notification should be sent because the notify user has no email
/// address.
fn tape_notification_recipient(mode: &TapeNotificationMode) -> Option<Recipient> {
    match mode {
        TapeNotificationMode::LegacySendmail { notify_user } => {
            lookup_user_email(notify_user).map(|email| {
                Recipient::Email(EmailRecipient {
                    mailto: vec![email],
                    ..Default::default()
                })
            })
        }
        TapeNotificationMode::NotificationSystem => Some(Recipient::Matcher),
    }
}

/// Lookup Datastore notify settings
pub fn lookup_datastore_notify_settings(
    store: &str,
) -> (Option<String>, DatastoreNotify, NotificationMode) {
    let mut email = None;

    let notify = DatastoreNotify {
        gc: None,
        verify: None,
        sync: None,
        prune: None,
    };

    let (config, _digest) = match pbs_config::datastore::config() {
        Ok(result) => result,
        Err(_) => return (email, notify, NotificationMode::default()),
    };

    let config: DataStoreConfig = match config.lookup("datastore", store) {
        Ok(result) => result,
        Err(_) => return (email, notify, NotificationMode::default()),
    };

    email = match config.notify_user {
        Some(ref userid) => lookup_user_email(userid),
        None => lookup_user_email(Userid::root_userid()),
    };

    let notification_mode = config.notification_mode.unwrap_or_default();
    let notify_str = config.notify.unwrap_or_default();

    if let Ok(value) = DatastoreNotify::API_SCHEMA.parse_property_string(&notify_str) {
        if let Ok(notify) = serde_json::from_value(value) {
            return (email, notify, notification_mode);
        }
    }

    (email, notify, notification_mode)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, symlink};
    use std::path::PathBuf;

    use super::*;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(name: &str) -> Self {
            let mut path = std::env::var_os("CARGO_TARGET_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("target"));
            path.push("testout");
            path.push("server_notifications");
            path.push(format!("{name}-{}", std::process::id()));

            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn ensure_notification_dirs_creates_and_fixes_queue_dir() {
        let root = TestDir::new("ensure_creates_and_fixes");
        let base = root.path().join("notifications");
        let queue = base.join(QUEUE_DIR_NAME);
        let uid = Uid::effective();
        let gid = Gid::effective();

        ensure_notification_dirs(&base, uid, uid, gid).unwrap();
        assert_eq!(
            std::fs::symlink_metadata(&queue).unwrap().mode() & 0o7777,
            0o3770
        );

        // Relax mode on an existing queue directory and verify it gets restored.
        nix::sys::stat::fchmodat(
            None,
            &queue,
            Mode::from_bits_truncate(0o700),
            nix::sys::stat::FchmodatFlags::FollowSymlink,
        )
        .unwrap();
        ensure_notification_dirs(&base, uid, uid, gid).unwrap();
        assert_eq!(
            std::fs::symlink_metadata(&queue).unwrap().mode() & 0o7777,
            0o3770
        );
    }

    #[test]
    fn ensure_notification_dirs_rejects_symlinks() {
        let root = TestDir::new("ensure_rejects_symlinks");
        let outside = root.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        nix::sys::stat::fchmodat(
            None,
            &outside,
            Mode::from_bits_truncate(0o700),
            nix::sys::stat::FchmodatFlags::FollowSymlink,
        )
        .unwrap();

        let uid = Uid::effective();
        let gid = Gid::effective();

        // Symlink at the notification base directory must not be traversed.
        let base_link = root.path().join("notifications");
        symlink(&outside, &base_link).unwrap();
        assert!(ensure_notification_dirs(&base_link, uid, uid, gid).is_err());
        assert!(!outside.join(QUEUE_DIR_NAME).exists());
        assert_eq!(
            std::fs::symlink_metadata(&outside).unwrap().mode() & 0o7777,
            0o700
        );
        std::fs::remove_file(&base_link).unwrap();

        // Symlink at the queue subdirectory must not be followed or modified.
        std::fs::create_dir(&base_link).unwrap();
        symlink(&outside, base_link.join(QUEUE_DIR_NAME)).unwrap();
        assert!(ensure_notification_dirs(&base_link, uid, uid, gid).is_err());
        assert_eq!(
            std::fs::symlink_metadata(&outside).unwrap().mode() & 0o7777,
            0o700
        );
    }

    #[test]
    fn migrate_leftover_notifications_moves_only_new_uuid_json_files() {
        let root = TestDir::new("migrate_normal");
        let base = root.path().join("notifications");
        let queue = base.join(QUEUE_DIR_NAME);
        let uid = Uid::effective();
        let gid = Gid::effective();
        ensure_notification_dirs(&base, uid, uid, gid).unwrap();

        let id1 = Uuid::generate();
        let id2 = Uuid::generate();
        std::fs::write(base.join(format!("{id1}.json")), b"old-spool-1").unwrap();
        std::fs::write(base.join(format!("{id2}.json")), b"spoofed").unwrap();
        std::fs::write(base.join(format!("{id1}.json.tmp_123456")), b"partial").unwrap();
        std::fs::write(base.join("not-a-uuid.json"), b"ignored").unwrap();

        // Pre-existing queued entry for id2 must not be overwritten.
        let existing_dst = queue.join(format!("notification-{id2}"));
        std::fs::write(&existing_dst, b"root-queued").unwrap();

        migrate_leftover_notifications_in(&base, uid).unwrap();

        assert!(!base.join(format!("{id1}.json")).exists());
        assert_eq!(
            std::fs::read(queue.join(format!("notification-{id1}"))).unwrap(),
            b"old-spool-1"
        );
        assert_eq!(std::fs::read(&existing_dst).unwrap(), b"root-queued");
        assert!(base.join(format!("{id2}.json")).exists());
        assert!(base.join(format!("{id1}.json.tmp_123456")).exists());
        assert!(base.join("not-a-uuid.json").exists());
    }

    #[test]
    fn migrate_leftover_notifications_rejects_symlinks_and_wrong_owner() {
        let root = TestDir::new("migrate_rejects_unsafe");
        let outside = root.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        let uid = Uid::effective();
        let id = Uuid::generate();

        // Symlinked queue subdirectory must not be followed.
        let base = root.path().join("notifications");
        std::fs::create_dir(&base).unwrap();
        symlink(&outside, base.join(QUEUE_DIR_NAME)).unwrap();
        std::fs::write(base.join(format!("{id}.json")), b"payload").unwrap();
        assert!(migrate_leftover_notifications_in(&base, uid).is_err());
        assert!(!outside.join(format!("notification-{id}")).exists());
        assert!(base.join(format!("{id}.json")).exists());

        // Symlinked base directory must not be followed.
        let base_link = root.path().join("notifications-link");
        symlink(&base, &base_link).unwrap();
        assert!(migrate_leftover_notifications_in(&base_link, uid).is_err());

        // Real queue directory owned by an unexpected UID must be refused.
        std::fs::remove_file(base.join(QUEUE_DIR_NAME)).unwrap();
        std::fs::create_dir(base.join(QUEUE_DIR_NAME)).unwrap();
        let wrong_uid = Uid::from_raw(uid.as_raw().wrapping_add(1));
        assert!(migrate_leftover_notifications_in(&base, wrong_uid).is_err());
        assert!(
            !base
                .join(QUEUE_DIR_NAME)
                .join(format!("notification-{id}"))
                .exists()
        );
    }
}
