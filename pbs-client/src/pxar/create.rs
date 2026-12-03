use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString, OsStr};
use std::fmt::Display;
use std::io::{self, Read};
use std::mem::size_of;
use std::ops::Range;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};

use anyhow::{Context, Error, bail};
use futures::FutureExt;
use futures::future::BoxFuture;
use nix::dir::Dir;
use nix::errno::Errno;
use nix::fcntl::OFlag;
use nix::sys::stat::{FileStat, Mode};
use serde::{Deserialize, Serialize};

use pathpatterns::{MatchEntry, MatchFlag, MatchList, MatchType, PatternFlag};
use proxmox_sys::error::SysError;
use pxar::accessor::ReadAt;
use pxar::accessor::aio::{Accessor, Directory, FileEntry};
use pxar::encoder::{LinkOffset, PayloadOffset, SeqWrite};
use pxar::{EntryKind, Metadata, PxarVariant};

use proxmox_human_byte::HumanByte;
use proxmox_io::vec;
use proxmox_log::{debug, error, info, warn};
#[cfg(not(target_os = "macos"))]
use proxmox_sys::fs::acl;
use proxmox_sys::fs::{self, xattr};

use pbs_datastore::catalog::BackupCatalogWriter;
use pbs_datastore::dynamic_index::DynamicIndexReader;
use pbs_datastore::index::IndexFile;

use crate::inject_reused_chunks::InjectChunks;
use crate::pxar::Flags;
use crate::pxar::changed_dirs::{Change, ChangedDirs};
use crate::pxar::look_ahead_cache::{
    CacheEntry, CacheEntryData, CarriedEntry, CarriedKind, PxarLookaheadCache,
};
use crate::pxar::metadata::errno_is_unsupported;
use crate::pxar::tools::assert_single_path_component;

const CHUNK_PADDING_THRESHOLD: f64 = 0.1;

/// Set by `tmutil addexclusion` and by applications on what Time Machine should leave out.
#[cfg(target_os = "macos")]
const TIME_MACHINE_EXCLUDED: &CStr = c"com.apple.metadata:com_apple_backup_excludeItem";

/// Pxar options for creating a pxar archive/stream
#[derive(Default)]
pub struct PxarCreateOptions {
    /// Device/mountpoint st_dev numbers that should be included. None for no limitation.
    pub device_set: Option<HashSet<u64>>,
    /// Exclusion patterns
    pub patterns: Vec<MatchEntry>,
    /// Maximum number of entries to hold in memory
    pub entries_max: usize,
    /// Skip lost+found directory
    pub skip_lost_and_found: bool,
    /// Skip xattrs of files that return E2BIG error
    pub skip_e2big_xattr: bool,
    /// Leave out files whose contents are not on disk (iCloud and File Provider placeholders)
    /// and report them, instead of failing. macOS only.
    pub skip_placeholders: bool,
    /// Leave out entries that carry the Time Machine exclusion attribute, with everything
    /// below them, and count them. macOS only.
    pub skip_tm_excluded: bool,
    /// Reference state for partial backups
    pub previous_ref: Option<PxarPrevRef>,
    /// Maximum number of lookahead cache entries
    pub max_cache_size: Option<usize>,
    /// The directories that changed since the snapshot of `previous_ref`. With it, only those
    /// are read from disk; the others are carried over from the previous metadata archive.
    pub changed_dirs: Option<ChangedDirs>,
    #[cfg(target_os = "macos")]
    pub native_payloads: Option<Arc<super::darwin_archive::NativePayloads>>,
}

pub type MetadataArchiveReader = Arc<dyn ReadAt + Send + Sync + 'static>;

/// Stateful information of previous backups snapshots for partial backups
pub struct PxarPrevRef {
    /// Reference accessor for metadata comparison
    pub accessor: Accessor<MetadataArchiveReader>,
    /// Reference index for reusing payload chunks
    pub payload_index: DynamicIndexReader,
    /// Reference archive name for partial backups
    pub archive_name: String,
}

fn detect_fs_type(fd: RawFd) -> Result<i64, Errno> {
    let mut fs_stat = std::mem::MaybeUninit::uninit();
    let res = unsafe { libc::fstatfs(fd, fs_stat.as_mut_ptr()) };
    Errno::result(res)?;
    let fs_stat = unsafe { fs_stat.assume_init() };

    #[cfg(target_os = "macos")]
    {
        let name = unsafe { CStr::from_ptr(fs_stat.f_fstypename.as_ptr()) }.to_bytes();
        if matches!(name, b"devfs" | b"autofs" | b"fdesc" | b"volfs" | b"procfs") {
            return Ok(-1);
        }
    }
    Ok(fs_stat.f_type as i64)
}

fn strip_ascii_whitespace(line: &[u8]) -> &[u8] {
    let line = match line.iter().position(|&b| !b.is_ascii_whitespace()) {
        Some(n) => &line[n..],
        None => return &[],
    };
    match line.iter().rev().position(|&b| !b.is_ascii_whitespace()) {
        Some(n) => &line[..(line.len() - n)],
        None => &[],
    }
}

#[cfg(not(target_os = "macos"))]
#[rustfmt::skip]
pub fn is_virtual_file_system(magic: i64) -> bool {
    use proxmox_sys::linux::magic::*;

    matches!(magic, BINFMTFS_MAGIC |
        CGROUP2_SUPER_MAGIC |
        CGROUP_SUPER_MAGIC |
        CONFIGFS_MAGIC |
        DEBUGFS_MAGIC |
        DEVPTS_SUPER_MAGIC |
        EFIVARFS_MAGIC |
        FUSE_CTL_SUPER_MAGIC |
        HUGETLBFS_MAGIC |
        MQUEUE_MAGIC |
        NFSD_MAGIC |
        PROC_SUPER_MAGIC |
        PSTOREFS_MAGIC |
        RPCAUTH_GSSMAGIC |
        SECURITYFS_MAGIC |
        SELINUX_MAGIC |
        SMACK_MAGIC |
        SYSFS_MAGIC)
}

#[cfg(target_os = "macos")]
pub fn is_virtual_file_system(magic: i64) -> bool {
    magic == -1
}

trait UniqueContext<T> {
    fn unique_context<S>(self, context: S) -> Result<T, anyhow::Error>
    where
        S: Display + Send + Sync + 'static;
}

impl<T> UniqueContext<T> for Result<T, anyhow::Error> {
    fn unique_context<S>(self, context: S) -> Result<T, anyhow::Error>
    where
        S: Display + Send + Sync + 'static,
    {
        match self {
            Ok(ok) => Ok(ok),
            Err(err) => {
                let last_error = err.chain().next();
                if let Some(e) = last_error {
                    if e.to_string() == context.to_string() {
                        return Err(err);
                    }
                }
                Err(err.context(context))
            }
        }
    }
}

#[derive(Eq, PartialEq, Hash)]
pub(crate) struct HardLinkInfo {
    st_dev: u64,
    st_ino: u64,
}

#[derive(Default)]
struct ReuseStats {
    files_reused_count: u64,
    files_hardlink_count: u64,
    files_reencoded_count: u64,
    total_injected_count: u64,
    partial_chunks_count: u64,
    total_injected_size: u64,
    total_reused_payload_size: u64,
    total_reencoded_size: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct PbsClientPrelude {
    #[serde(skip_serializing_if = "Option::is_none")]
    exclude_patterns: Option<String>,
}

struct Archiver {
    feature_flags: Flags,
    fs_feature_flags: Flags,
    fs_magic: i64,
    patterns: Vec<MatchEntry>,
    #[allow(clippy::type_complexity)]
    callback: Box<dyn FnMut(&Path) -> Result<(), Error> + Send>,
    catalog: Option<Arc<Mutex<dyn BackupCatalogWriter + Send>>>,
    path: PathBuf,
    entry_counter: usize,
    entry_limit: usize,
    current_st_dev: libc::dev_t,
    device_set: Option<HashSet<u64>>,
    hardlinks: HashMap<HardLinkInfo, (PathBuf, LinkOffset)>,
    file_copy_buffer: Vec<u8>,
    skip_e2big_xattr: bool,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    skip_placeholders: bool,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    skip_tm_excluded: bool,
    forced_boundaries: Option<mpsc::Sender<InjectChunks>>,
    suggested_boundaries: Option<mpsc::Sender<u64>>,
    previous_payload_index: Option<DynamicIndexReader>,
    cache: PxarLookaheadCache,
    // Highest payload offset accepted as reusable so far. Mirrors the encoder's accumulated
    // strict-monotonic-offset invariant on the read side, so that a previous archive written by
    // an older client without the encode-time check is detected here and the affected file is
    // re-encoded instead of reused.
    last_reusable_offset: Option<u64>,
    reuse_stats: ReuseStats,
    split_archive: bool,
    /// The directories that changed since the previous snapshot, when the caller knows them.
    changed_dirs: Option<ChangedDirs>,
    /// The archived directory, to open a directory below it that the walk did not come through.
    root: Option<OwnedFd>,
    /// The files carried over, in archive order: where each was in the previous metadata
    /// archive and, once written, where it is in the new one. A hard link refers to its
    /// target by position, so carrying a link over needs the new position of its target.
    carried_files: Vec<(u64, Option<LinkOffset>)>,
    #[cfg(target_os = "macos")]
    native_payloads: Option<Arc<super::darwin_archive::NativePayloads>>,
    #[cfg(target_os = "macos")]
    symlink_targets: HashMap<HardLinkInfo, std::ffi::OsString>,
}

type Encoder<'a, T> = pxar::encoder::aio::Encoder<'a, T>;

pub struct PxarWriters<T> {
    archive: PxarVariant<T, T>,
    catalog: Option<Arc<Mutex<dyn BackupCatalogWriter + Send>>>,
}

impl<T> PxarWriters<T> {
    pub fn new(
        archive: PxarVariant<T, T>,
        catalog: Option<Arc<Mutex<dyn BackupCatalogWriter + Send>>>,
    ) -> Self {
        Self { archive, catalog }
    }
}

pub async fn create_archive<T, F>(
    source_dir: Dir,
    writers: PxarWriters<T>,
    feature_flags: Flags,
    callback: F,
    options: PxarCreateOptions,
    forced_boundaries: Option<mpsc::Sender<InjectChunks>>,
    suggested_boundaries: Option<mpsc::Sender<u64>>,
) -> Result<(), Error>
where
    T: SeqWrite + Send,
    F: FnMut(&Path) -> Result<(), Error> + Send + 'static,
{
    let fs_magic = detect_fs_type(source_dir.as_raw_fd())?;
    if is_virtual_file_system(fs_magic) {
        bail!("refusing to backup a virtual file system");
    }

    let mut fs_feature_flags = Flags::from_magic(fs_magic);

    let stat = nix::sys::stat::fstat(source_dir.as_raw_fd())?;
    let metadata = get_metadata_with_options(
        source_dir.as_raw_fd(),
        &stat,
        feature_flags & fs_feature_flags,
        fs_magic,
        &mut fs_feature_flags,
        options.skip_e2big_xattr,
        &options,
    )
    .context("failed to get metadata for source directory")?;

    let mut device_set = options.device_set.clone();
    if let Some(ref mut set) = device_set {
        set.insert(stat.st_dev as u64);
    }

    let mut patterns = options.patterns;

    if options.skip_lost_and_found {
        patterns.push(MatchEntry::parse_pattern(
            "lost+found",
            PatternFlag::PATH_NAME,
            MatchType::Exclude,
        )?);
    }

    let split_archive = writers.archive.payload().is_some();
    let prelude = if split_archive && !patterns.is_empty() {
        let prelude = PbsClientPrelude {
            exclude_patterns: Some(String::from_utf8(generate_pxar_excludes_cli(
                &patterns[..],
            ))?),
        };
        Some(serde_json::to_vec(&prelude)?)
    } else {
        None
    };

    let metadata_mode = options.previous_ref.is_some() && split_archive;
    let (previous_payload_index, previous_metadata_accessor) =
        if let Some(refs) = options.previous_ref {
            (
                Some(refs.payload_index),
                refs.accessor.open_root().await.ok(),
            )
        } else {
            (None, None)
        };

    // Carrying directories over needs the previous archive to take them from.
    let changed_dirs = options
        .changed_dirs
        .filter(|_| metadata_mode && previous_metadata_accessor.is_some());
    let root = match changed_dirs {
        Some(_) => Some(
            unsafe { std::os::fd::BorrowedFd::borrow_raw(source_dir.as_raw_fd()) }
                .try_clone_to_owned()?,
        ),
        None => None,
    };

    let mut encoder = Encoder::new(writers.archive, &metadata, prelude.as_deref()).await?;

    let mut archiver = Archiver {
        feature_flags,
        fs_feature_flags,
        fs_magic,
        callback: Box::new(callback),
        patterns,
        catalog: writers.catalog,
        path: PathBuf::new(),
        entry_counter: 0,
        entry_limit: options.entries_max,
        current_st_dev: stat.st_dev,
        device_set,
        hardlinks: HashMap::new(),
        file_copy_buffer: vec::undefined(4 * 1024 * 1024),
        skip_e2big_xattr: options.skip_e2big_xattr,
        skip_placeholders: options.skip_placeholders,
        skip_tm_excluded: options.skip_tm_excluded,
        forced_boundaries,
        suggested_boundaries,
        previous_payload_index,
        cache: PxarLookaheadCache::new(options.max_cache_size),
        last_reusable_offset: None,
        reuse_stats: ReuseStats::default(),
        split_archive,
        changed_dirs,
        root,
        carried_files: Vec::new(),
        #[cfg(target_os = "macos")]
        native_payloads: options.native_payloads,
        #[cfg(target_os = "macos")]
        symlink_targets: HashMap::new(),
    };

    archiver
        .archive_dir_contents(&mut encoder, previous_metadata_accessor, source_dir, true)
        .await?;

    if metadata_mode {
        archiver
            .flush_cached_reusing_if_below_threshold(&mut encoder, false)
            .await?;
    }

    encoder.finish().await?;
    encoder.close().await?;

    if metadata_mode {
        info!("Change detection summary:");
        info!(
            " - {} total files ({} hardlinks)",
            archiver.reuse_stats.files_reused_count
                + archiver.reuse_stats.files_reencoded_count
                + archiver.reuse_stats.files_hardlink_count,
            archiver.reuse_stats.files_hardlink_count,
        );
        info!(
            " - {} unchanged, reusable files with {} data",
            archiver.reuse_stats.files_reused_count,
            HumanByte::from(archiver.reuse_stats.total_reused_payload_size),
        );
        info!(
            " - {} changed or non-reusable files with {} data",
            archiver.reuse_stats.files_reencoded_count,
            HumanByte::from(archiver.reuse_stats.total_reencoded_size),
        );
        info!(
            " - {} padding in {} partially reused chunks",
            HumanByte::from(
                archiver.reuse_stats.total_injected_size
                    - archiver.reuse_stats.total_reused_payload_size
            ),
            archiver.reuse_stats.partial_chunks_count,
        );
    }
    Ok(())
}

struct FileListEntry {
    name: CString,
    path: PathBuf,
    stat: FileStat,
}

impl Archiver {
    /// Get the currently effective feature flags. (Requested flags masked by the file system
    /// feature flags).
    fn flags(&self) -> Flags {
        self.feature_flags & self.fs_feature_flags
    }

    fn archive_dir_contents<'a, T: SeqWrite + Send>(
        &'a mut self,
        encoder: &'a mut Encoder<'_, T>,
        mut previous_metadata_accessor: Option<Directory<MetadataArchiveReader>>,
        mut dir: Dir,
        is_root: bool,
    ) -> BoxFuture<'a, Result<(), Error>> {
        async move {
            let entry_counter = self.entry_counter;
            crate::report::walked_dir();

            let old_patterns_count = self.patterns.len();
            self.read_pxar_excludes(dir.as_raw_fd())?;

            let mut file_list = self.generate_directory_file_list(&mut dir, is_root)?;

            if is_root && old_patterns_count > 0 && previous_metadata_accessor.is_none() {
                file_list.push(FileListEntry {
                    name: CString::new(".pxarexclude-cli").unwrap(),
                    path: PathBuf::new(),
                    stat: unsafe { std::mem::zeroed() },
                });
            }

            let dir_fd = dir.as_raw_fd();

            let old_path = std::mem::take(&mut self.path);

            for file_entry in file_list {
                let file_name = file_entry.name.to_bytes();

                if is_root && file_name == b".pxarexclude-cli" {
                    if !self.split_archive {
                        self.encode_pxarexclude_cli(encoder, &file_entry.name, old_patterns_count)
                            .await?;
                    }
                    continue;
                }

                (self.callback)(&file_entry.path)?;
                self.path = file_entry.path;
                self.add_entry(
                    encoder,
                    &mut previous_metadata_accessor,
                    dir_fd,
                    &file_entry.name,
                    &file_entry.stat,
                )
                .await
                .unique_context(format!("error at {:?}", self.path))?;
            }
            self.path = old_path;
            self.entry_counter = entry_counter;
            self.patterns.truncate(old_patterns_count);

            Ok(())
        }
        .boxed()
    }

    /// Record an accepted reusable payload offset from the previous metadata archive.
    ///
    /// Returns `false` if `offset` is not strictly greater than the last accepted offset, which
    /// signals a duplicate or non-monotonic previous archive. The caller must then treat the file
    /// as non-reusable so the encoder's strict offset check cannot reject the eventual
    /// `add_payload_ref`. Tracking is global to catch inversions that span cache ranges.
    fn try_record_reusable_offset(&mut self, offset: u64) -> bool {
        try_record_strictly_greater(&mut self.last_reusable_offset, offset)
    }

    async fn is_reusable_entry(
        &mut self,
        previous_metadata_accessor: &Option<Directory<MetadataArchiveReader>>,
        file_name: &Path,
        metadata: &Metadata,
        file_size: u64,
    ) -> Result<Option<Range<u64>>, Error> {
        if let Some(previous_metadata_accessor) = previous_metadata_accessor {
            if let Some(file_entry) = previous_metadata_accessor.lookup(file_name).await? {
                if metadata == file_entry.metadata() {
                    if let EntryKind::File {
                        payload_offset: Some(offset),
                        size,
                        ..
                    } = file_entry.entry().kind()
                    {
                        if file_size != *size {
                            return Ok(None);
                        }
                        // a previous archive written by an older client version may contain
                        // duplicate or non-monotonic PXAR_PAYLOAD_REF offsets for distinct files.
                        // Re-encoding the affected file lets the chain self-heal and avoids the
                        // pxar strict offset check rejecting the whole backup.
                        if !self.try_record_reusable_offset(*offset) {
                            let last = self.last_reusable_offset.unwrap_or(0);
                            warn!(
                                "re-encode: {file_name:?} previous archive payload offset \
                                 {offset} not strictly greater than last seen {last}, \
                                 treating as non-reusable"
                            );
                            return Ok(None);
                        }
                        let range =
                            *offset..*offset + size + size_of::<pxar::format::Header>() as u64;
                        debug!(
                            "reusable: {file_name:?} at range {range:?} has unchanged metadata."
                        );
                        return Ok(Some(range));
                    }
                    debug!("re-encode: {file_name:?} not a regular file.");
                    return Ok(None);
                }
                debug!("re-encode: {file_name:?} metadata did not match.");
                return Ok(None);
            }
            debug!("re-encode: {file_name:?} not found in previous archive.");
        }

        Ok(None)
    }

    /// openat() wrapper which allows but logs `EACCES` and turns `ENOENT` into `None`.
    ///
    /// The `existed` flag is set when iterating through a directory to note that we know the file
    /// is supposed to exist and we should warn if it doesnt'.
    fn open_file(
        &mut self,
        parent: RawFd,
        file_name: &CStr,
        oflags: OFlag,
        existed: bool,
    ) -> Result<Option<OwnedFd>, Error> {
        // common flags we always want to use:
        let oflags = oflags | OFlag::O_CLOEXEC | OFlag::O_NOCTTY;

        #[cfg(not(target_os = "macos"))]
        let mut noatime = OFlag::O_NOATIME;
        #[cfg(target_os = "macos")]
        let mut noatime = OFlag::empty();
        #[cfg(target_os = "macos")]
        let oflags = if oflags.contains(OFlag::from_bits_retain(libc::O_SYMLINK)) {
            let mut native = oflags;
            native.remove(OFlag::O_NOFOLLOW);
            native
        } else {
            oflags
        };
        loop {
            return match proxmox_sys::fd::openat(
                &parent,
                file_name,
                oflags | noatime,
                Mode::empty(),
            ) {
                Ok(fd) => Ok(Some(fd)),
                Err(Errno::ENOENT) => {
                    if existed {
                        self.report_vanished_file();
                    }
                    Ok(None)
                }
                Err(Errno::EACCES) => {
                    warn!("failed to open file: {:?}: access denied", file_name);
                    crate::report::warning(format!("not readable, left out: {:?}", self.path));
                    Ok(None)
                }
                Err(Errno::ESTALE) => {
                    self.report_stale_file_handle(None);
                    Ok(None)
                }
                Err(Errno::EPERM) if !noatime.is_empty() => {
                    // Retry without O_NOATIME:
                    noatime = OFlag::empty();
                    continue;
                }
                // macOS answers "operation not permitted" for what its privacy protection
                // guards, even with Full Disk Access for some files. Like a file without
                // read permission, such a file is left out and reported; it does not end
                // the backup.
                #[cfg(target_os = "macos")]
                Err(Errno::EPERM) => {
                    warn!("failed to open file: {:?}: operation not permitted", file_name);
                    crate::report::warning(format!("not readable, left out: {:?}", self.path));
                    Ok(None)
                }
                Err(other) => Err(Error::from(other)),
            };
        }
    }

    fn read_pxar_excludes(&mut self, parent: RawFd) -> Result<(), Error> {
        let fd = match self.open_file(parent, c".pxarexclude", OFlag::O_RDONLY, false)? {
            Some(fd) => fd,
            None => return Ok(()),
        };

        let old_pattern_count = self.patterns.len();

        let path_bytes = self.path.as_os_str().as_bytes();

        let file = unsafe { std::fs::File::from_raw_fd(fd.into_raw_fd()) };

        use io::BufRead;
        for line in io::BufReader::new(file).split(b'\n') {
            let line = match line {
                Ok(line) => line,
                Err(err) => {
                    warn!(
                        "ignoring .pxarexclude after read error in {:?}: {}",
                        self.path, err,
                    );
                    self.patterns.truncate(old_pattern_count);
                    return Ok(());
                }
            };

            let line = strip_ascii_whitespace(&line);

            if line.is_empty() || line[0] == b'#' {
                continue;
            }

            let mut buf;
            let (line, mode, anchored) = if line[0] == b'/' {
                buf = Vec::with_capacity(path_bytes.len() + 2 + line.len());
                // need to anchor the base path if it is not
                if !path_bytes.is_empty() && !path_bytes.starts_with(b"/") {
                    buf.push(b'/');
                }
                buf.extend(path_bytes);
                buf.extend(line);
                (&buf[..], MatchType::Exclude, true)
            } else if line.starts_with(b"!/") {
                // inverted case with absolute path
                buf = Vec::with_capacity(path_bytes.len() + 1 + line.len());
                if !path_bytes.is_empty() && !path_bytes.starts_with(b"/") {
                    buf.push(b'/');
                }
                buf.extend(path_bytes);
                buf.extend(&line[1..]); // without the '!'
                (&buf[..], MatchType::Include, true)
            } else if line.starts_with(b"!") {
                (&line[1..], MatchType::Include, false)
            } else {
                (line, MatchType::Exclude, false)
            };

            let line = OsStr::from_bytes(line);
            let line_normalized = crate::pxar::tools::normalize_lexically(line);
            if line_normalized.as_os_str() != line {
                warn!(
                    "Sanitized exclude pattern. Exclude patterns are relative to the current \
                    backup root, not the current working directory and should not contain '.' or \
                    '..' as path segments."
                );
            }
            match MatchEntry::parse_pattern(
                line_normalized.as_os_str().as_bytes(),
                PatternFlag::PATH_NAME,
                mode,
            ) {
                Ok(pattern) => {
                    if anchored {
                        self.patterns.push(pattern.add_flags(MatchFlag::ANCHORED));
                    } else {
                        self.patterns.push(pattern);
                    }
                }
                Err(err) => {
                    error!("bad pattern in {:?}: {}", self.path, err);
                }
            }
        }

        Ok(())
    }

    async fn encode_pxarexclude_cli<T: SeqWrite + Send>(
        &mut self,
        encoder: &mut Encoder<'_, T>,
        file_name: &CStr,
        patterns_count: usize,
    ) -> Result<(), Error> {
        let content = generate_pxar_excludes_cli(&self.patterns[..patterns_count]);
        if let Some(ref catalog) = self.catalog {
            catalog
                .lock()
                .unwrap()
                .add_file(file_name, content.len() as u64, 0)?;
        }

        let mut metadata = Metadata::default();
        metadata.stat.mode = pxar::format::mode::IFREG | 0o600;
        // use uid/gid of client process so the backup snapshot might be restored by the same
        // potentially non-root user
        metadata.stat.uid = unsafe { libc::getuid() };
        metadata.stat.gid = unsafe { libc::getgid() };

        let mut file = encoder
            .create_file(&metadata, ".pxarexclude-cli", content.len() as u64)
            .await?;
        file.write_all(&content).await?;

        Ok(())
    }

    fn generate_directory_file_list(
        &mut self,
        dir: &mut Dir,
        is_root: bool,
    ) -> Result<Vec<FileListEntry>, Error> {
        let dir_fd = dir.as_raw_fd();

        let mut file_list = Vec::new();

        for file in dir.iter() {
            let file = file?;

            let file_name = file.file_name();
            let file_name_bytes = file_name.to_bytes();
            if file_name_bytes == b"." || file_name_bytes == b".." {
                continue;
            }

            if is_root && file_name_bytes == b".pxarexclude-cli" {
                continue;
            }

            let os_file_name = OsStr::from_bytes(file_name_bytes);
            assert_single_path_component(os_file_name)?;
            let full_path = self.path.join(os_file_name);

            let match_path = PathBuf::from("/").join(full_path.clone());

            let mut stat_result: Option<FileStat> = None;

            let do_stat = || {
                nix::sys::stat::fstatat(
                    Some(dir_fd),
                    file_name,
                    nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW,
                )
            };

            let match_result = self
                .patterns
                .matches(match_path.as_os_str().as_bytes(), || {
                    Ok::<_, Errno>(match &stat_result {
                        Some(result) => result.st_mode as u32,
                        None => stat_result.insert(do_stat()?).st_mode as u32,
                    })
                });

            let stat_result = match match_result {
                Ok(Some(MatchType::Exclude)) => {
                    debug!("matched by exclude pattern '{full_path:?}'");
                    continue;
                }
                Ok(_) => stat_result.map_or_else(do_stat, Ok),
                Err(e) => Err(e),
            };

            let stat = match stat_result {
                Ok(stat) => stat,
                Err(err) if err.not_found() => {
                    warn!("warning: file vanished while reading directory: {full_path:?}");
                    continue;
                }
                Err(Errno::EACCES) => {
                    // may happen for fuse mountpoints without allow_other or allow_root
                    warn!("warning: failed to stat file: {full_path:?}: access denied");
                    continue;
                }
                Err(Errno::ESTALE) => {
                    self.report_stale_file_handle(Some(&full_path));
                    continue;
                }
                Err(err) => {
                    return Err(err).context(format!("stat failed on {full_path:?}"));
                }
            };

            self.entry_counter += 1;
            if self.entry_counter > self.entry_limit {
                bail!(
                    "exceeded allowed number of file entries (> {})",
                    self.entry_limit
                );
            }

            file_list.push(FileListEntry {
                name: file_name.to_owned(),
                path: full_path,
                stat,
            });
        }

        file_list.sort_unstable_by(|a, b| a.name.cmp(&b.name));

        Ok(file_list)
    }

    fn report_stale_file_handle(&self, path: Option<&PathBuf>) {
        let path = path.unwrap_or(&self.path);
        warn!("warning: stale file handle encountered while reading: {path:?}");
    }

    fn report_vanished_file(&self) {
        warn!("warning: file vanished while reading: {:?}", self.path);
    }

    fn report_file_shrunk_while_reading(&self) {
        warn!(
            "warning: file size shrunk while reading: {:?}, file will be padded with zeros!",
            self.path,
        );
    }

    fn report_file_grew_while_reading(&self) {
        warn!(
            "warning: file size increased while reading: {:?}, file will be truncated!",
            self.path,
        );
    }

    async fn add_entry<T: SeqWrite + Send>(
        &mut self,
        encoder: &mut Encoder<'_, T>,
        previous_metadata: &mut Option<Directory<MetadataArchiveReader>>,
        parent: RawFd,
        c_file_name: &CStr,
        stat: &FileStat,
    ) -> Result<(), Error> {
        #[cfg(target_os = "macos")]
        if self
            .native_payloads
            .as_ref()
            .is_some_and(|spool| spool.is_spool(stat))
        {
            info!("skipping active native metadata spool: {:?}", self.path);
            return Ok(());
        }
        #[cfg(target_os = "macos")]
        if stat.st_flags & 0x40000000 != 0 {
            if self.skip_placeholders {
                info!("skipping placeholder, its contents are not on disk: {:?}", self.path);
                crate::report::skipped_placeholder(&self.path);
                return Ok(());
            }
            bail!(
                "dataless file must be downloaded before backup: {:?}",
                self.path
            );
        }
        // macOS does not open a socket file in any way ("operation not supported on socket"),
        // so its attributes cannot be read. Whoever listens on it makes it again; it is left
        // out without a word, as there are dozens in a home folder.
        #[cfg(target_os = "macos")]
        if stat.st_mode & libc::S_IFMT == libc::S_IFSOCK {
            debug!("skipping socket: {:?}", self.path);
            return Ok(());
        }
        let file_mode = stat.st_mode & libc::S_IFMT;
        let open_mode = if file_mode == libc::S_IFREG || file_mode == libc::S_IFDIR {
            OFlag::empty()
        } else {
            {
                #[cfg(not(target_os = "macos"))]
                {
                    OFlag::O_PATH
                }
                #[cfg(target_os = "macos")]
                {
                    if file_mode == libc::S_IFLNK {
                        OFlag::from_bits_retain(libc::O_SYMLINK)
                    } else {
                        OFlag::from_bits_retain(libc::O_EVTONLY) | OFlag::O_NONBLOCK
                    }
                }
            }
        };

        let fd = self.open_file(
            parent,
            c_file_name,
            open_mode | OFlag::O_RDONLY | OFlag::O_NOFOLLOW,
            true,
        )?;

        let fd = match fd {
            Some(fd) => fd,
            None => return Ok(()),
        };

        #[cfg(target_os = "macos")]
        if self.skip_tm_excluded && xattr::fgetxattr(fd.as_raw_fd(), TIME_MACHINE_EXCLUDED).is_ok() {
            info!("skipping, excluded from Time Machine: {:?}", self.path);
            crate::report::excluded_by_time_machine();
            return Ok(());
        }
        crate::report::entry(&self.path);

        #[cfg(target_os = "macos")]
        if file_mode == libc::S_IFLNK {
            let target = nix::fcntl::readlinkat(Some(parent), c_file_name)?;
            let observed = nix::sys::stat::fstatat(
                Some(parent),
                c_file_name,
                nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW,
            )?;
            if observed.st_ino != stat.st_ino || observed.st_dev != stat.st_dev {
                bail!("symlink changed during capture");
            }
            self.symlink_targets.insert(
                HardLinkInfo {
                    st_dev: stat.st_dev as u64,
                    st_ino: stat.st_ino,
                },
                target,
            );
        }
        #[cfg(target_os = "macos")]
        let captured = super::darwin_archive::capture(
            fd.as_raw_fd(),
            stat,
            self.flags(),
            self.native_payloads.as_ref(),
        );
        #[cfg(not(target_os = "macos"))]
        let captured = get_metadata(
            fd.as_raw_fd(),
            stat,
            self.flags(),
            self.fs_magic,
            &mut self.fs_feature_flags,
            self.skip_e2big_xattr,
        );
        let metadata = match captured {
            Ok(metadata) => metadata,
            Err(err) => {
                if let Some(Errno::ESTALE) = err.downcast_ref::<Errno>() {
                    self.report_stale_file_handle(None);
                    return Ok(());
                }
                #[cfg(target_os = "macos")]
                if let Some(Errno::EPERM | Errno::EACCES) = err.downcast_ref::<Errno>() {
                    warn!("failed to read metadata: {:?}: {err}", self.path);
                    crate::report::warning(format!("not readable, left out: {:?}", self.path));
                    return Ok(());
                }
                return Err(err);
            }
        };

        if self.previous_payload_index.is_none() {
            return self
                .add_entry_to_archive(encoder, &mut None, c_file_name, stat, fd, &metadata, None)
                .await;
        }

        // Avoid having to many open file handles in cached entries
        if self.cache.is_full() {
            debug!("Max cache size reached, reuse cached entries");
            self.flush_cached_reusing_if_below_threshold(encoder, true)
                .await?;
        }

        if metadata.is_regular_file() {
            if stat.st_nlink > 1 {
                let link_info = HardLinkInfo {
                    st_dev: stat.st_dev as u64,
                    st_ino: stat.st_ino,
                };
                if !self.carried_files.is_empty()
                    && !self.cache.contains_hardlink(&link_info)
                    && !self.hardlinks.contains_key(&link_info)
                {
                    let file_name: &Path = OsStr::from_bytes(c_file_name.to_bytes()).as_ref();
                    self.note_carried_link_target(encoder, previous_metadata, file_name, stat)
                        .await?;
                }
                if self.cache.contains_hardlink(&link_info) {
                    // This hardlink has been seen by the lookahead cache already, put it on the cache
                    // with a dummy offset and continue without lookup and chunk injection.
                    // On flushing or re-encoding, the logic there will store the actual hardlink with
                    // offset.
                    self.cache.insert(
                        fd,
                        c_file_name.into(),
                        *stat,
                        metadata.clone(),
                        PayloadOffset::default(),
                        self.path.clone(),
                    );
                    return Ok(());
                } else {
                    // mark this hardlink as seen by the lookahead cache
                    self.cache.insert_hardlink(link_info);
                }
            }

            let file_name: &Path = OsStr::from_bytes(c_file_name.to_bytes()).as_ref();
            let file_size = stat.st_size as u64;
            if let Some(payload_range) = self
                .is_reusable_entry(previous_metadata, file_name, &metadata, file_size)
                .await?
            {
                if !self.cache.try_extend_range(payload_range.clone()) {
                    debug!("Cache range has hole, new range: {payload_range:?}");
                    self.flush_cached_reusing_if_below_threshold(encoder, true)
                        .await?;
                    // range has to be set after flushing of cached entries, which resets the range
                    self.cache.update_range(payload_range.clone());
                }

                // offset relative to start of current range, does not include possible padding of
                // actual chunks, which needs to be added before encoding the payload reference
                let offset =
                    PayloadOffset::default().add(payload_range.start - self.cache.range().start);
                debug!("Offset relative to range start: {offset:?}");

                self.cache.insert(
                    fd,
                    c_file_name.into(),
                    *stat,
                    metadata.clone(),
                    offset,
                    self.path.clone(),
                );
                return Ok(());
            } else {
                self.flush_cached_reusing_if_below_threshold(encoder, false)
                    .await?;
            }
        } else if self.cache.caching_enabled() {
            self.cache.insert(
                fd.try_clone()?,
                c_file_name.into(),
                *stat,
                metadata.clone(),
                PayloadOffset::default(),
                self.path.clone(),
            );

            if metadata.is_dir() {
                self.add_directory(
                    encoder,
                    previous_metadata,
                    Dir::from_fd(fd.into_raw_fd())?,
                    c_file_name,
                    &metadata,
                    stat,
                )
                .await?;
            }
            return Ok(());
        }

        self.encode_entries_to_archive(encoder, None).await?;
        self.add_entry_to_archive(
            encoder,
            previous_metadata,
            c_file_name,
            stat,
            fd,
            &metadata,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn add_entry_to_archive<T: SeqWrite + Send>(
        &mut self,
        encoder: &mut Encoder<'_, T>,
        previous_metadata: &mut Option<Directory<MetadataArchiveReader>>,
        c_file_name: &CStr,
        stat: &FileStat,
        fd: OwnedFd,
        metadata: &Metadata,
        payload_offset: Option<PayloadOffset>,
    ) -> Result<(), Error> {
        use pxar::format::mode;

        let file_name: &Path = OsStr::from_bytes(c_file_name.to_bytes()).as_ref();
        match metadata.file_type() {
            mode::IFREG => {
                let link_info = HardLinkInfo {
                    st_dev: stat.st_dev as u64,
                    st_ino: stat.st_ino,
                };

                if stat.st_nlink > 1 {
                    if let Some((path, offset)) = self.hardlinks.get(&link_info) {
                        if let Some(ref catalog) = self.catalog {
                            catalog.lock().unwrap().add_hardlink(c_file_name)?;
                        }

                        encoder.add_hardlink(file_name, path, *offset).await?;

                        return Ok(());
                    }
                }

                let file_size = stat.st_size as u64;
                if let Some(ref catalog) = self.catalog {
                    catalog
                        .lock()
                        .unwrap()
                        .add_file(c_file_name, file_size, stat.st_mtime)?;
                }

                if let Some(sender) = self.suggested_boundaries.as_mut() {
                    let offset = encoder.payload_position()?.raw();
                    sender.send(offset)?;
                }

                let offset: LinkOffset = if let Some(payload_offset) = payload_offset {
                    self.reuse_stats.total_reused_payload_size +=
                        file_size + size_of::<pxar::format::Header>() as u64;
                    self.reuse_stats.files_reused_count += 1;

                    encoder
                        .add_payload_ref(metadata, file_name, file_size, payload_offset)
                        .await?
                } else {
                    self.reuse_stats.total_reencoded_size +=
                        file_size + size_of::<pxar::format::Header>() as u64;
                    self.reuse_stats.files_reencoded_count += 1;

                    self.add_regular_file(encoder, fd, file_name, metadata, file_size)
                        .await?
                };

                if stat.st_nlink > 1 {
                    self.reuse_stats.files_hardlink_count += 1;
                    self.hardlinks
                        .insert(link_info, (self.path.clone(), offset));
                }

                Ok(())
            }
            mode::IFDIR => {
                let dir = Dir::from_fd(fd.into_raw_fd())?;
                self.add_directory(encoder, previous_metadata, dir, c_file_name, metadata, stat)
                    .await
            }
            mode::IFSOCK => {
                if let Some(ref catalog) = self.catalog {
                    catalog.lock().unwrap().add_socket(c_file_name)?;
                }

                Ok(encoder.add_socket(metadata, file_name).await?)
            }
            mode::IFIFO => {
                if let Some(ref catalog) = self.catalog {
                    catalog.lock().unwrap().add_fifo(c_file_name)?;
                }

                Ok(encoder.add_fifo(metadata, file_name).await?)
            }
            mode::IFLNK => {
                if let Some(ref catalog) = self.catalog {
                    catalog.lock().unwrap().add_symlink(c_file_name)?;
                }

                self.add_symlink(encoder, fd, file_name, metadata).await
            }
            mode::IFBLK => {
                if let Some(ref catalog) = self.catalog {
                    catalog.lock().unwrap().add_block_device(c_file_name)?;
                }

                self.add_device(encoder, file_name, metadata, stat).await
            }
            mode::IFCHR => {
                if let Some(ref catalog) = self.catalog {
                    catalog.lock().unwrap().add_char_device(c_file_name)?;
                }

                self.add_device(encoder, file_name, metadata, stat).await
            }
            other => bail!(
                "encountered unknown file type: 0x{:x} (0o{:o})",
                other,
                other
            ),
        }
    }

    async fn flush_cached_reusing_if_below_threshold<T: SeqWrite + Send>(
        &mut self,
        encoder: &mut Encoder<'_, T>,
        keep_last_chunk: bool,
    ) -> Result<(), Error> {
        if self.cache.range().is_empty() {
            // only non regular file entries (e.g. directories) in cache, allows to do regular encoding
            self.encode_entries_to_archive(encoder, None).await?;
            return Ok(());
        }

        if let Some(ref ref_payload_index) = self.previous_payload_index {
            // Take ownership of previous last chunk, only update where it must be injected
            let prev_last_chunk = self.cache.take_last_chunk();
            let range = self.cache.range();
            let (mut indices, start_padding, end_padding) =
                lookup_dynamic_entries(ref_payload_index, range)?;
            let mut padding = start_padding + end_padding;
            let total_size = (range.end - range.start) + padding;

            // must use the same identity predicate as the absorb branch below; otherwise
            // a dedup collision subtracts an unrelated chunk's bytes from padding.
            if let (Some(first), Some(last)) = (indices.first(), prev_last_chunk.as_ref()) {
                if last.same_indexed_chunk_as(first) {
                    // Update padding used for threshold calculation only
                    let used = last.size() - last.padding;
                    padding -= used;
                }
            }

            let ratio = padding as f64 / total_size as f64;

            // do not reuse chunks if introduced padding higher than threshold
            // opt for re-encoding in that case, unless there are files among the cached
            // entries that were carried over from the previous archive: those were not
            // opened, and reading them is what carrying them over is there to avoid
            if ratio > CHUNK_PADDING_THRESHOLD && !self.cache.has_carried_files() {
                debug!(
                    "Padding ratio: {ratio} > {CHUNK_PADDING_THRESHOLD}, padding: {}, total {}, chunks: {}",
                    HumanByte::from(padding),
                    HumanByte::from(total_size),
                    indices.len(),
                );
                self.cache.update_last_chunk(prev_last_chunk);
                self.encode_entries_to_archive(encoder, None).await?;
            } else {
                debug!(
                    "Padding ratio: {ratio} < {CHUNK_PADDING_THRESHOLD}, padding: {}, total {}, chunks: {}",
                    HumanByte::from(padding),
                    HumanByte::from(total_size),
                    indices.len(),
                );

                // inject the kept back chunk unless it refers to the same index entry
                // as the new range's first: digests differ when the previous range ended
                // on a chunk boundary, and matching digests at different `end_offset`s
                // are a dedup collision in the previous archive (same content at distinct
                // index positions). Both cases need an explicit injection.
                if let (Some(first), Some(last)) = (indices.first_mut(), prev_last_chunk) {
                    if !last.same_indexed_chunk_as(first) {
                        // make sure to inject previous last chunk before encoding entries
                        self.inject_chunks_at_current_payload_position(encoder, vec![last])?;
                    } else {
                        let used = last.size() - last.padding;
                        first.padding -= used;
                    }
                }

                let base_offset = Some(encoder.payload_position()?.add(start_padding));
                self.encode_entries_to_archive(encoder, base_offset).await?;

                if keep_last_chunk {
                    self.cache.update_last_chunk(indices.pop());
                }

                self.inject_chunks_at_current_payload_position(encoder, indices)?;
            }

            Ok(())
        } else {
            bail!("cannot reuse chunks without previous index reader");
        }
    }

    // Take ownership of cached entries and encode them to the archive
    // Encode with reused payload chunks when base offset is some, re-encode otherwise
    async fn encode_entries_to_archive<T: SeqWrite + Send>(
        &mut self,
        encoder: &mut Encoder<'_, T>,
        base_offset: Option<PayloadOffset>,
    ) -> Result<(), Error> {
        if let Some(prev) = self.cache.take_last_chunk() {
            // make sure to inject previous last chunk before encoding entries
            self.inject_chunks_at_current_payload_position(encoder, vec![prev])?;
        }

        // take ownership of cached entries and reset caching state
        let (entries, start_path) = self.cache.take_and_reset();
        let old_path = self.path.clone();
        self.path = start_path;
        debug!(
            "Got {} cache entries to encode: reuse is {}",
            entries.len(),
            base_offset.is_some()
        );

        for entry in entries {
            match entry {
                CacheEntry::RegEntry(CacheEntryData {
                    fd,
                    c_file_name,
                    stat,
                    metadata,
                    payload_offset,
                }) => {
                    let file_name = OsStr::from_bytes(c_file_name.to_bytes());
                    self.path.push(file_name);
                    self.add_entry_to_archive(
                        encoder,
                        &mut None,
                        &c_file_name,
                        &stat,
                        fd,
                        &metadata,
                        base_offset.map(|base_offset| payload_offset.add(base_offset.raw())),
                    )
                    .await?;
                    self.path.pop();
                }
                CacheEntry::DirEntry(CacheEntryData {
                    c_file_name,
                    metadata,
                    ..
                }) => {
                    let file_name = OsStr::from_bytes(c_file_name.to_bytes());
                    self.path.push(file_name);
                    if let Some(ref catalog) = self.catalog {
                        catalog.lock().unwrap().start_directory(&c_file_name)?;
                    }
                    let dir_name = OsStr::from_bytes(c_file_name.to_bytes());
                    encoder.create_directory(dir_name, &metadata).await?;
                }
                CacheEntry::DirEnd => {
                    encoder.finish().await?;
                    if let Some(ref catalog) = self.catalog {
                        catalog.lock().unwrap().end_directory()?;
                    }
                    self.path.pop();
                }
                CacheEntry::Carried(entry) => {
                    self.encode_carried_entry(encoder, entry, base_offset)
                        .await?
                }
            }
        }

        self.path = old_path;

        Ok(())
    }

    fn inject_chunks_at_current_payload_position<T: SeqWrite + Send>(
        &mut self,
        encoder: &mut Encoder<'_, T>,
        reused_chunks: Vec<ReusableDynamicEntry>,
    ) -> Result<(), Error> {
        let mut injection_boundary = encoder.payload_position()?;

        for chunks in reused_chunks.chunks(128) {
            let chunks = chunks.to_vec();
            let mut size = PayloadOffset::default();

            for chunk in chunks.iter() {
                debug!(
                    "Injecting chunk with {} padding (chunk size {})",
                    HumanByte::from(chunk.padding),
                    HumanByte::from(chunk.size()),
                );
                self.reuse_stats.total_injected_size += chunk.size();
                self.reuse_stats.total_injected_count += 1;

                if chunk.padding > 0 {
                    self.reuse_stats.partial_chunks_count += 1;
                }

                size = size.add(chunk.size());
            }

            let inject_chunks = InjectChunks {
                boundary: injection_boundary.raw(),
                chunks,
                size: size.raw() as usize,
            };

            if let Some(sender) = self.forced_boundaries.as_mut() {
                sender.send(inject_chunks)?;
            } else {
                bail!("missing injection queue");
            };

            injection_boundary = injection_boundary.add(size.raw());
            debug!("Advance payload position by: {size:?}");
            encoder.advance(size)?;
        }

        Ok(())
    }

    async fn add_directory<T: SeqWrite + Send>(
        &mut self,
        encoder: &mut Encoder<'_, T>,
        previous_metadata_accessor: &mut Option<Directory<MetadataArchiveReader>>,
        dir: Dir,
        c_dir_name: &CStr,
        metadata: &Metadata,
        stat: &FileStat,
    ) -> Result<(), Error> {
        let dir_name = OsStr::from_bytes(c_dir_name.to_bytes());

        let old_fs_magic = self.fs_magic;
        let old_fs_feature_flags = self.fs_feature_flags;
        let old_st_dev = self.current_st_dev;

        let mut skip_contents = false;
        if old_st_dev != stat.st_dev {
            match detect_fs_type(dir.as_raw_fd()) {
                Ok(fs_magic) => self.fs_magic = fs_magic,
                Err(Errno::ESTALE) => {
                    self.report_stale_file_handle(None);
                    return Ok(());
                }
                Err(err) => return Err(err.into()),
            }
            self.fs_feature_flags = Flags::from_magic(self.fs_magic);
            self.current_st_dev = stat.st_dev;

            if is_virtual_file_system(self.fs_magic) {
                skip_contents = true;
            } else if let Some(set) = &self.device_set {
                skip_contents = !set.contains(&(stat.st_dev as u64));
            }
        }

        if !self.cache.caching_enabled() {
            if let Some(ref catalog) = self.catalog {
                catalog.lock().unwrap().start_directory(c_dir_name)?;
            }
            encoder.create_directory(dir_name, metadata).await?;
        }

        let result = if skip_contents {
            info!("skipping mount point: {:?}", self.path);
            Ok(())
        } else {
            let mut dir_accessor = None;
            let mut unchanged = false;
            if let Some(accessor) = previous_metadata_accessor.as_mut() {
                if let Some(file_entry) = accessor.lookup(dir_name).await? {
                    if file_entry.entry().is_dir() {
                        unchanged = file_entry.metadata() == metadata;
                        let dir = file_entry.enter_directory().await?;
                        dir_accessor = Some(dir);
                    }
                }
            }
            // A directory that is not named in the list of changed directories, and looks
            // itself as it did in the previous snapshot, is not read: its entries are taken
            // from there. One that looks different may be another directory under this name.
            let carry = unchanged
                && old_st_dev == stat.st_dev
                && dir_accessor.is_some()
                && self
                    .changed_dirs
                    .as_ref()
                    .is_some_and(|list| list.state(&self.path) != Change::Read);
            if carry && self.carry_dir_contents(encoder, &mut dir_accessor).await? {
                Ok(())
            } else {
                self.archive_dir_contents(encoder, dir_accessor, dir, false)
                    .await
            }
        };

        self.fs_magic = old_fs_magic;
        self.fs_feature_flags = old_fs_feature_flags;
        self.current_st_dev = old_st_dev;

        if !self.cache.caching_enabled() {
            encoder.finish().await?;
            if let Some(ref catalog) = self.catalog {
                catalog.lock().unwrap().end_directory()?;
            }
        } else {
            self.cache.insert_dir_end();
        }

        result
    }

    /// The entries directly in the directory `previous`, in the order they have in the
    /// archive, when all of them can be taken over as they are. None when the directory has
    /// to be read from disk instead:
    ///
    /// * the list of changed directories names a directory in it that is not among them;
    /// * it has a `.pxarexclude` file, whose patterns are needed for what is read below it;
    /// * an entry refers to attribute data that was not taken in from the previous snapshot;
    /// * its files are not in the order of their contents in the previous payload archive.
    async fn carriable_entries(
        &mut self,
        previous: &Directory<MetadataArchiveReader>,
    ) -> Result<Option<Vec<FileEntry<MetadataArchiveReader>>>, Error> {
        let mut entries = Vec::with_capacity(previous.entry_count());
        let mut listing = previous.read_dir();
        while let Some(entry) = listing.next().await {
            entries.push(entry?.decode_entry().await?);
        }
        // the listing follows the lookup table; contents have to be referred to in archive order
        entries.sort_unstable_by_key(|entry| entry.entry_range_info().entry_range.start);

        if let Some(list) = self.changed_dirs.as_ref() {
            // the list names a directory in here that the previous snapshot does not have:
            // it was made since, so entries of this directory changed, whatever the list says
            let unknown = list.named_in(&self.path).into_iter().any(|name| {
                !entries
                    .iter()
                    .any(|entry| entry.file_name() == name && entry.is_dir())
            });
            if unknown {
                return Ok(None);
            }
        }

        let mut last_offset = self.last_reusable_offset;
        for entry in &entries {
            match entry.kind() {
                EntryKind::File {
                    payload_offset: Some(offset),
                    ..
                } => {
                    if !try_record_strictly_greater(&mut last_offset, *offset) {
                        return Ok(None);
                    }
                }
                EntryKind::Directory
                | EntryKind::Symlink(_)
                | EntryKind::Hardlink(_)
                | EntryKind::Device(_)
                | EntryKind::Fifo
                | EntryKind::Socket => (),
                _ => return Ok(None),
            }
            if entry.file_name().as_bytes() == b".pxarexclude" {
                return Ok(None);
            }
            #[cfg(target_os = "macos")]
            if let Some(store) = self.native_payloads.as_ref() {
                if !super::darwin_archive::keep_payloads(entry.metadata(), store)? {
                    return Ok(None);
                }
            }
        }
        Ok(Some(entries))
    }

    /// Takes the contents of the directory at `self.path` over from the previous archive
    /// without reading the directory from disk: entries, metadata, and for a file the place
    /// of its contents in the previous payload archive. Directories below it are taken over
    /// the same way, except those the list of changed directories names, which are read.
    ///
    /// Returns false, with nothing written, when the directory has to be read from disk.
    fn carry_dir_contents<'a, T: SeqWrite + Send>(
        &'a mut self,
        encoder: &'a mut Encoder<'_, T>,
        previous: &'a mut Option<Directory<MetadataArchiveReader>>,
    ) -> BoxFuture<'a, Result<bool, Error>> {
        async move {
            let Some(directory) = previous.as_ref() else {
                return Ok(false);
            };
            let Some(entries) = self.carriable_entries(directory).await? else {
                debug!("not carried over, read from disk: {:?}", self.path);
                return Ok(false);
            };
            self.carry_entries(encoder, previous, entries).await?;
            Ok(true)
        }
        .boxed()
    }

    /// Writes the entries of the directory at `self.path` as [`Self::carriable_entries`]
    /// found them in `previous`, that directory in the previous archive.
    fn carry_entries<'a, T: SeqWrite + Send>(
        &'a mut self,
        encoder: &'a mut Encoder<'_, T>,
        previous: &'a mut Option<Directory<MetadataArchiveReader>>,
        entries: Vec<FileEntry<MetadataArchiveReader>>,
    ) -> BoxFuture<'a, Result<(), Error>> {
        async move {
            crate::report::carried_dir();

            for entry in entries {
                let c_file_name = CString::new(entry.file_name().as_bytes())?;
                self.path.push(entry.file_name());
                let result = self
                    .carry_entry(encoder, previous, &entry, c_file_name)
                    .await
                    .unique_context(format!("error at {:?}", self.path));
                self.path.pop();
                result?;
            }
            Ok(())
        }
        .boxed()
    }

    /// One entry of a directory that is carried over; `self.path` is the entry's.
    async fn carry_entry<T: SeqWrite + Send>(
        &mut self,
        encoder: &mut Encoder<'_, T>,
        parent: &mut Option<Directory<MetadataArchiveReader>>,
        entry: &FileEntry<MetadataArchiveReader>,
        c_file_name: CString,
    ) -> Result<(), Error> {
        (self.callback)(&self.path)?;

        // carried entries hold no file descriptor, but their metadata: write them out in time
        if self.cache.is_full() {
            self.flush_cached_reusing_if_below_threshold(encoder, true)
                .await?;
        }

        let mut directory = None;
        let kind = match entry.kind() {
            EntryKind::Directory => {
                let named = self
                    .changed_dirs
                    .as_ref()
                    .is_some_and(|list| list.state(&self.path) == Change::Read);
                let previous = entry.enter_directory().await?;
                let entries = match named {
                    true => None,
                    false => self.carriable_entries(&previous).await?,
                };
                let Some(entries) = entries else {
                    // read with its own metadata as well: it may be why it has to be read
                    return self
                        .add_entry_from_disk(encoder, parent, &c_file_name)
                        .await;
                };
                directory = Some((previous, entries));
                CarriedKind::Directory
            }
            EntryKind::File {
                size,
                payload_offset: Some(offset),
                ..
            } => {
                if !self.try_record_reusable_offset(*offset) {
                    // only with a previous archive whose contents are out of order
                    return self
                        .add_entry_from_disk(encoder, parent, &c_file_name)
                        .await;
                }
                let range = *offset..*offset + size + size_of::<pxar::format::Header>() as u64;
                if !self.cache.try_extend_range(range.clone()) {
                    self.flush_cached_reusing_if_below_threshold(encoder, true)
                        .await?;
                    self.cache.update_range(range.clone());
                }
                // in archive order these positions only grow, so that a link finds its target
                let link_target = entry
                    .entry_range_info()
                    .filename_header_offset
                    .filter(|position| {
                        self.carried_files
                            .last()
                            .is_none_or(|(last, _)| last < position)
                    })
                    .map(|position| {
                        self.carried_files.push((position, None));
                        self.carried_files.len() - 1
                    });
                CarriedKind::File {
                    size: *size,
                    payload_offset: PayloadOffset::default()
                        .add(range.start - self.cache.range().start),
                    link_target,
                }
            }
            EntryKind::Hardlink(link) => match self.carried_link_target(entry) {
                Some(link_target) => CarriedKind::Hardlink {
                    link_target,
                    path: link.as_os_str().to_owned(),
                },
                // its target was read from disk, where this link is found to be one too
                None => {
                    return self
                        .add_entry_from_disk(encoder, parent, &c_file_name)
                        .await;
                }
            },
            EntryKind::Symlink(link) => CarriedKind::Symlink(link.as_os_str().to_owned()),
            EntryKind::Device(device) => CarriedKind::Device(device.clone()),
            EntryKind::Fifo => CarriedKind::Fifo,
            EntryKind::Socket => CarriedKind::Socket,
            _ => bail!("entry cannot be carried over from the previous archive"),
        };

        crate::report::entry(&self.path);
        let parent_path = self.path.parent().unwrap_or(Path::new("")).to_path_buf();
        self.cache.insert_carried(
            CarriedEntry {
                c_file_name,
                metadata: entry.metadata().clone(),
                kind,
            },
            &parent_path,
        );

        if let Some((previous, entries)) = directory {
            self.carry_entries(encoder, &mut Some(previous), entries)
                .await?;
            if self.cache.caching_enabled() {
                self.cache.insert_dir_end();
            } else {
                encoder.finish().await?;
                if let Some(ref catalog) = self.catalog {
                    catalog.lock().unwrap().end_directory()?;
                }
            }
        }
        Ok(())
    }

    /// Writes an entry that was carried over, when the cache is emptied.
    async fn encode_carried_entry<T: SeqWrite + Send>(
        &mut self,
        encoder: &mut Encoder<'_, T>,
        entry: CarriedEntry,
        base_offset: Option<PayloadOffset>,
    ) -> Result<(), Error> {
        let CarriedEntry {
            c_file_name,
            metadata,
            kind,
        } = entry;
        let file_name: &Path = OsStr::from_bytes(c_file_name.to_bytes()).as_ref();
        if let Some(ref catalog) = self.catalog {
            let mut catalog = catalog.lock().unwrap();
            match &kind {
                CarriedKind::Directory => catalog.start_directory(&c_file_name)?,
                CarriedKind::File { size, .. } => {
                    catalog.add_file(&c_file_name, *size, metadata.stat.mtime.secs)?
                }
                CarriedKind::Symlink(_) => catalog.add_symlink(&c_file_name)?,
                CarriedKind::Hardlink { .. } => catalog.add_hardlink(&c_file_name)?,
                CarriedKind::Device(_) if metadata.file_type() == pxar::format::mode::IFBLK => {
                    catalog.add_block_device(&c_file_name)?
                }
                CarriedKind::Device(_) => catalog.add_char_device(&c_file_name)?,
                CarriedKind::Fifo => catalog.add_fifo(&c_file_name)?,
                CarriedKind::Socket => catalog.add_socket(&c_file_name)?,
            }
        }
        match kind {
            CarriedKind::Directory => {
                self.path.push(file_name);
                encoder.create_directory(file_name, &metadata).await?;
            }
            CarriedKind::File {
                size,
                payload_offset,
                link_target,
            } => {
                let base_offset = base_offset
                    .context("a file carried over has no contents in the previous archive")?;
                self.reuse_stats.total_reused_payload_size +=
                    size + size_of::<pxar::format::Header>() as u64;
                self.reuse_stats.files_reused_count += 1;
                let offset = encoder
                    .add_payload_ref(
                        &metadata,
                        file_name,
                        size,
                        payload_offset.add(base_offset.raw()),
                    )
                    .await?;
                if let Some(index) = link_target {
                    self.carried_files[index].1 = Some(offset);
                }
            }
            CarriedKind::Hardlink { link_target, path } => {
                let offset = self.carried_files[link_target]
                    .1
                    .context("a hard link carried over comes before its target")?;
                self.reuse_stats.files_hardlink_count += 1;
                encoder
                    .add_hardlink(file_name, Path::new(&path), offset)
                    .await?;
            }
            CarriedKind::Symlink(target) => {
                encoder.add_symlink(&metadata, file_name, target).await?;
            }
            CarriedKind::Device(device) => {
                encoder.add_device(&metadata, file_name, device).await?;
            }
            CarriedKind::Fifo => encoder.add_fifo(&metadata, file_name).await?,
            CarriedKind::Socket => encoder.add_socket(&metadata, file_name).await?,
        }
        Ok(())
    }

    /// For a hard link in the previous archive: the place in `carried_files` of its target,
    /// when that was carried over.
    fn carried_link_target(&self, link: &FileEntry<MetadataArchiveReader>) -> Option<usize> {
        let EntryKind::Hardlink(target) = link.kind() else {
            return None;
        };
        let position = link
            .entry_range_info()
            .filename_header_offset?
            .checked_sub(target.offset)?;
        self.carried_files
            .binary_search_by_key(&position, |(position, _)| *position)
            .ok()
    }

    /// A file on disk with several links, in a directory that is read, was a hard link in
    /// the previous archive, and its target there was carried over: the walk has not seen
    /// the target and would store this file a second time. When the target on disk still is
    /// the same file, note it, so that this one becomes a link to it again.
    async fn note_carried_link_target<T: SeqWrite + Send>(
        &mut self,
        encoder: &mut Encoder<'_, T>,
        previous: &Option<Directory<MetadataArchiveReader>>,
        file_name: &Path,
        stat: &FileStat,
    ) -> Result<(), Error> {
        let (Some(previous), Some(root)) = (previous, self.root.as_ref()) else {
            return Ok(());
        };
        let Some(entry) = previous.lookup(file_name).await? else {
            return Ok(());
        };
        let (EntryKind::Hardlink(target), Some(index)) =
            (entry.kind(), self.carried_link_target(&entry))
        else {
            return Ok(());
        };
        let path = PathBuf::from(target.as_os_str());
        let same = nix::sys::stat::fstatat(
            Some(root.as_raw_fd()),
            &path,
            nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW,
        )
        .is_ok_and(|found| found.st_dev == stat.st_dev && found.st_ino == stat.st_ino);
        if !same {
            return Ok(());
        }
        if self.carried_files[index].1.is_none() {
            // the target is among the cached entries: write them, to learn where it is
            self.flush_cached_reusing_if_below_threshold(encoder, true)
                .await?;
        }
        if let Some(offset) = self.carried_files[index].1 {
            let link_info = HardLinkInfo {
                st_dev: stat.st_dev as u64,
                st_ino: stat.st_ino,
            };
            self.reuse_stats.files_hardlink_count += 1;
            self.hardlinks.insert(link_info, (path, offset));
        }
        Ok(())
    }

    /// Opens the directory at `path` below the archived directory. None, with a warning, when
    /// it is not there or may not be read: the list of changed directories named something
    /// that is gone, which is fine, or left out a change above it.
    fn open_below_root(&mut self, path: &Path) -> Result<Option<Dir>, Error> {
        let root = self
            .root
            .as_ref()
            .context("no archived directory to open below")?;
        let path = if path.as_os_str().is_empty() {
            Path::new(".")
        } else {
            path
        };
        match proxmox_sys::fd::openat(
            root,
            path,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => Ok(Some(Dir::from_fd(fd.into_raw_fd())?)),
            Err(Errno::ENOENT | Errno::ENOTDIR | Errno::ELOOP) => {
                warn!("named as changed, but not a directory any more: {path:?}");
                Ok(None)
            }
            Err(Errno::EACCES | Errno::EPERM) => {
                warn!("failed to open directory: {path:?}: access denied");
                crate::report::warning(format!("not readable, left out: {path:?}"));
                Ok(None)
            }
            Err(other) => Err(Error::from(other)).context(format!("failed to open {path:?}")),
        }
    }

    /// Reads the entry at `self.path` from disk, in a directory that is otherwise carried
    /// over. `parent` is that directory in the previous archive.
    async fn add_entry_from_disk<T: SeqWrite + Send>(
        &mut self,
        encoder: &mut Encoder<'_, T>,
        parent: &mut Option<Directory<MetadataArchiveReader>>,
        c_file_name: &CStr,
    ) -> Result<(), Error> {
        let parent_path = self.path.parent().unwrap_or(Path::new("")).to_path_buf();
        let Some(dir) = self.open_below_root(&parent_path)? else {
            return Ok(());
        };
        let stat = match nix::sys::stat::fstatat(
            Some(dir.as_raw_fd()),
            c_file_name,
            nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW,
        ) {
            Ok(stat) => stat,
            Err(Errno::ENOENT) => {
                warn!("named as changed, but not there any more: {:?}", self.path);
                return Ok(());
            }
            Err(err) => return Err(err).context(format!("stat failed on {:?}", self.path)),
        };
        self.add_entry(encoder, parent, dir.as_raw_fd(), c_file_name, &stat)
            .await
    }

    async fn add_regular_file<T: SeqWrite + Send>(
        &mut self,
        encoder: &mut Encoder<'_, T>,
        fd: OwnedFd,
        file_name: &Path,
        metadata: &Metadata,
        file_size: u64,
    ) -> Result<LinkOffset, Error> {
        let mut file = unsafe { std::fs::File::from_raw_fd(fd.into_raw_fd()) };
        #[cfg(target_os = "macos")]
        let before = nix::sys::stat::fstat(file.as_raw_fd())?;
        let mut remaining = file_size;
        let mut out = encoder.create_file(metadata, file_name, file_size).await?;
        while remaining != 0 {
            let mut got = match file.read(&mut self.file_copy_buffer[..]) {
                Ok(0) => break,
                Ok(got) => got,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => bail!(err),
            };
            if got as u64 > remaining {
                #[cfg(target_os = "macos")]
                bail!("source file grew while being archived: {:?}", self.path);
                #[cfg(not(target_os = "macos"))]
                self.report_file_grew_while_reading();
                got = remaining as usize;
            }
            out.write_all(&self.file_copy_buffer[..got]).await?;
            remaining -= got as u64;
        }
        if remaining > 0 {
            #[cfg(target_os = "macos")]
            bail!("source file shrank while being archived: {:?}", self.path);
            #[cfg(not(target_os = "macos"))]
            self.report_file_shrunk_while_reading();
            let to_zero = remaining.min(self.file_copy_buffer.len() as u64) as usize;
            vec::clear(&mut self.file_copy_buffer[..to_zero]);
            while remaining != 0 {
                let fill = remaining.min(self.file_copy_buffer.len() as u64) as usize;
                out.write_all(&self.file_copy_buffer[..fill]).await?;
                remaining -= fill as u64;
            }
        }

        #[cfg(target_os = "macos")]
        {
            let after = nix::sys::stat::fstat(file.as_raw_fd())?;
            if (
                before.st_size,
                before.st_ctime,
                before.st_ctime_nsec,
                before.st_mtime,
                before.st_mtime_nsec,
            ) != (
                after.st_size,
                after.st_ctime,
                after.st_ctime_nsec,
                after.st_mtime,
                after.st_mtime_nsec,
            ) || after.st_size as u64 != file_size
                || (after.st_mtime, after.st_mtime_nsec as u32)
                    != (metadata.stat.mtime.secs, metadata.stat.mtime.nanos)
            {
                bail!("source file changed while being archived: {:?}", self.path);
            }
        }
        Ok(out.file_offset())
    }

    async fn add_symlink<T: SeqWrite + Send>(
        &mut self,
        encoder: &mut Encoder<'_, T>,
        fd: OwnedFd,
        file_name: &Path,
        metadata: &Metadata,
    ) -> Result<(), Error> {
        #[cfg(not(target_os = "macos"))]
        let dest = match nix::fcntl::readlinkat(Some(fd.as_raw_fd()), &b""[..]) {
            Ok(dest) => dest,
            Err(Errno::ESTALE) => {
                self.report_stale_file_handle(None);
                return Ok(());
            }
            Err(err) => return Err(err.into()),
        };
        #[cfg(target_os = "macos")]
        let dest = {
            let stat = nix::sys::stat::fstat(fd.as_raw_fd())?;
            self.symlink_targets
                .get(&HardLinkInfo {
                    st_dev: stat.st_dev as u64,
                    st_ino: stat.st_ino,
                })
                .context("missing captured symlink target")?
                .clone()
        };
        encoder.add_symlink(metadata, file_name, dest).await?;
        Ok(())
    }

    async fn add_device<T: SeqWrite + Send>(
        &mut self,
        encoder: &mut Encoder<'_, T>,
        file_name: &Path,
        metadata: &Metadata,
        stat: &FileStat,
    ) -> Result<(), Error> {
        Ok(encoder
            .add_device(
                metadata,
                file_name,
                pxar::format::Device::from_dev_t(stat.st_rdev),
            )
            .await?)
    }
}

/// Dynamic entry reusable by payload references
#[derive(Clone, Debug)]
#[repr(C)]
pub struct ReusableDynamicEntry {
    size: u64,
    padding: u64,
    digest: [u8; 32],
    /// Absolute end position of this entry in the previous archive's payload index;
    /// together with `digest` the canonical identity tuple for an index entry -
    /// `digest` alone aliases dedup-collided entries at distinct index positions.
    end_offset: u64,
}

impl ReusableDynamicEntry {
    #[inline]
    pub fn size(&self) -> u64 {
        self.size
    }

    #[inline]
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// Returns whether `self` and `other` reference the same entry in the previous
    /// archive's payload index. Two distinct entries can share a digest (same chunk
    /// content via deduplication), so digest equality alone aliases dedup collisions;
    /// `end_offset` is the per-index-entry identity component that disambiguates them.
    #[inline]
    pub fn same_indexed_chunk_as(&self, other: &Self) -> bool {
        self.digest == other.digest && self.end_offset == other.end_offset
    }
}

/// Updates `last` to `offset` and returns `true` if `offset` is strictly greater than the current
/// value (or `last` is `None`). Returns `false` without modifying `last` for duplicate or
/// backwards offsets.
fn try_record_strictly_greater(last: &mut Option<u64>, offset: u64) -> bool {
    if let Some(prev) = *last {
        if offset <= prev {
            return false;
        }
    }
    *last = Some(offset);
    true
}

/// List of dynamic entries containing the data given by an offset range
fn lookup_dynamic_entries(
    index: &DynamicIndexReader,
    range: &Range<u64>,
) -> Result<(Vec<ReusableDynamicEntry>, u64, u64), Error> {
    let end_idx = index.index_count() - 1;
    let chunk_end = index.chunk_end(end_idx);
    let start = index.binary_search(0, 0, end_idx, chunk_end, range.start)?;

    let mut prev_end = if start == 0 {
        0
    } else {
        index.chunk_end(start - 1)
    };
    let padding_start = range.start - prev_end;
    let mut padding_end = 0;

    let mut indices = Vec::new();
    for dynamic_entry in &index.index()[start..] {
        let end = dynamic_entry.end();

        let reusable_dynamic_entry = ReusableDynamicEntry {
            size: (end - prev_end),
            padding: 0,
            digest: dynamic_entry.digest(),
            end_offset: end,
        };
        indices.push(reusable_dynamic_entry);

        if range.end <= end {
            padding_end = end - range.end;
            break;
        }
        prev_end = end;
    }

    if let Some(first) = indices.first_mut() {
        first.padding += padding_start;
    }

    if let Some(last) = indices.last_mut() {
        last.padding += padding_end;
    }

    Ok((indices, padding_start, padding_end))
}

fn get_metadata_with_options(
    fd: RawFd,
    stat: &FileStat,
    flags: Flags,
    magic: i64,
    fs_flags: &mut Flags,
    skip: bool,
    options: &PxarCreateOptions,
) -> Result<Metadata, Error> {
    #[cfg(target_os = "macos")]
    {
        let _ = (magic, fs_flags, skip);
        super::darwin_archive::capture(fd, stat, flags, options.native_payloads.as_ref())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = options;
        get_metadata(fd, stat, flags, magic, fs_flags, skip)
    }
}

#[cfg(not(target_os = "macos"))]
fn get_metadata(
    fd: RawFd,
    stat: &FileStat,
    flags: Flags,
    fs_magic: i64,
    fs_feature_flags: &mut Flags,
    skip_e2big_xattr: bool,
) -> Result<Metadata, Error> {
    // required for some of these
    let proc_path = Path::new("/proc/self/fd/").join(fd.to_string());

    let mut meta = Metadata {
        stat: pxar::Stat {
            mode: u64::from(stat.st_mode),
            flags: 0,
            uid: stat.st_uid,
            gid: stat.st_gid,
            mtime: pxar::format::StatxTimestamp::new(stat.st_mtime, stat.st_mtime_nsec as u32),
        },
        ..Default::default()
    };

    get_xattr_fcaps_acl(
        &mut meta,
        fd,
        &proc_path,
        flags,
        fs_feature_flags,
        skip_e2big_xattr,
    )?;
    get_chattr(&mut meta, fd)?;
    get_fat_attr(&mut meta, fd, fs_magic)?;
    get_quota_project_id(&mut meta, fd, flags, fs_magic)?;
    Ok(meta)
}

#[cfg(not(target_os = "macos"))]
fn get_fcaps(
    meta: &mut Metadata,
    fd: RawFd,
    flags: Flags,
    fs_feature_flags: &mut Flags,
) -> Result<(), Error> {
    if !flags.contains(Flags::WITH_FCAPS) {
        return Ok(());
    }

    match xattr::fgetxattr(fd, xattr::XATTR_NAME_FCAPS) {
        Ok(data) => {
            meta.fcaps = Some(pxar::format::FCaps { data });
            Ok(())
        }
        Err(Errno::ENODATA) => Ok(()),
        Err(Errno::EOPNOTSUPP) => {
            fs_feature_flags.remove(Flags::WITH_FCAPS);
            Ok(())
        }
        Err(Errno::EBADF) => Ok(()), // symlinks
        Err(err) => Err(err).context("failed to read file capabilities"),
    }
}

#[cfg(not(target_os = "macos"))]
fn get_xattr_fcaps_acl(
    meta: &mut Metadata,
    fd: RawFd,
    proc_path: &Path,
    flags: Flags,
    fs_feature_flags: &mut Flags,
    skip_e2big_xattr: bool,
) -> Result<(), Error> {
    if !flags.contains(Flags::WITH_XATTRS) {
        return Ok(());
    }

    let xattrs = match xattr::flistxattr(fd) {
        Ok(names) => names,
        Err(Errno::EOPNOTSUPP) => {
            fs_feature_flags.remove(Flags::WITH_XATTRS);
            return Ok(());
        }
        Err(Errno::E2BIG) => {
            match skip_e2big_xattr {
                true => return Ok(()),
                false => {
                    bail!("{} (try --skip-e2big-xattr)", Errno::E2BIG.to_string());
                }
            };
        }
        Err(Errno::EBADF) => return Ok(()), // symlinks
        Err(err) => return Err(err).context("failed to read xattrs"),
    };

    for attr in &xattrs {
        if xattr::is_security_capability(attr) {
            get_fcaps(meta, fd, flags, fs_feature_flags)?;
            continue;
        }

        if xattr::is_acl(attr) {
            get_acl(meta, proc_path, flags, fs_feature_flags)?;
            continue;
        }

        if !xattr::is_valid_xattr_name(attr) {
            continue;
        }

        match xattr::fgetxattr(fd, attr) {
            Ok(data) => meta
                .xattrs
                .push(pxar::format::XAttr::new(attr.to_bytes(), data)),
            Err(Errno::ENODATA) => (), // it got removed while we were iterating...
            Err(Errno::EOPNOTSUPP) => (), // shouldn't be possible so just ignore this
            Err(Errno::EBADF) => (),   // symlinks, shouldn't be able to reach this either
            Err(Errno::E2BIG) => {
                match skip_e2big_xattr {
                    true => return Ok(()),
                    false => {
                        bail!("{} (try --skip-e2big-xattr)", Errno::E2BIG.to_string());
                    }
                };
            }
            Err(err) => {
                return Err(err).context(format!("error reading extended attribute {attr:?}"));
            }
        }
    }

    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn get_chattr(metadata: &mut Metadata, fd: RawFd) -> Result<(), Error> {
    let mut attr: libc::c_long = 0;

    match unsafe { fs::read_attr_fd(fd, &mut attr) } {
        Ok(_) => (),
        Err(errno) if errno_is_unsupported(errno) => {
            return Ok(());
        }
        Err(err) => return Err(err).context("failed to read file attributes"),
    }

    metadata.stat.flags |= Flags::from_chattr(attr).bits();

    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn get_fat_attr(metadata: &mut Metadata, fd: RawFd, fs_magic: i64) -> Result<(), Error> {
    use proxmox_sys::linux::magic::*;

    if fs_magic != MSDOS_SUPER_MAGIC && fs_magic != FUSE_SUPER_MAGIC {
        return Ok(());
    }

    let mut attr: u32 = 0;

    match unsafe { fs::read_fat_attr_fd(fd, &mut attr) } {
        Ok(_) => (),
        Err(errno) if errno_is_unsupported(errno) => {
            return Ok(());
        }
        Err(err) => return Err(err).context("failed to read fat attributes"),
    }

    metadata.stat.flags |= Flags::from_fat_attr(attr).bits();

    Ok(())
}

/// Read the quota project id for an inode, supported on ext4/XFS/FUSE/ZFS filesystems
#[cfg(not(target_os = "macos"))]
fn get_quota_project_id(
    metadata: &mut Metadata,
    fd: RawFd,
    flags: Flags,
    magic: i64,
) -> Result<(), Error> {
    if !(metadata.is_dir() || metadata.is_regular_file()) {
        return Ok(());
    }

    if !flags.contains(Flags::WITH_QUOTA_PROJID) {
        return Ok(());
    }

    use proxmox_sys::linux::magic::*;

    match magic {
        EXT4_SUPER_MAGIC | XFS_SUPER_MAGIC | FUSE_SUPER_MAGIC | ZFS_SUPER_MAGIC => (),
        _ => return Ok(()),
    }

    let mut fsxattr = fs::FSXAttr::default();
    let res = unsafe { fs::fs_ioc_fsgetxattr(fd, &mut fsxattr) };

    // On some FUSE filesystems it can happen that ioctl is not supported.
    // For these cases projid is set to 0 while the error is ignored.
    if let Err(errno) = res {
        if errno_is_unsupported(errno) {
            return Ok(());
        } else {
            return Err(errno).context("error while reading quota project id");
        }
    }

    let projid = fsxattr.fsx_projid as u64;
    if projid != 0 {
        metadata.quota_project_id = Some(pxar::format::QuotaProjectId { projid });
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn get_acl(
    metadata: &mut Metadata,
    proc_path: &Path,
    flags: Flags,
    fs_feature_flags: &mut Flags,
) -> Result<(), Error> {
    if !flags.contains(Flags::WITH_ACL) {
        return Ok(());
    }

    if metadata.is_symlink() {
        return Ok(());
    }

    get_acl_do(metadata, proc_path, acl::ACL_TYPE_ACCESS, fs_feature_flags)?;

    if metadata.is_dir() {
        get_acl_do(metadata, proc_path, acl::ACL_TYPE_DEFAULT, fs_feature_flags)?;
    }

    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn get_acl_do(
    metadata: &mut Metadata,
    proc_path: &Path,
    acl_type: acl::ACLType,
    fs_feature_flags: &mut Flags,
) -> Result<(), Error> {
    // In order to be able to get ACLs with type ACL_TYPE_DEFAULT, we have
    // to create a path for acl_get_file(). acl_get_fd() only allows to get
    // ACL_TYPE_ACCESS attributes.
    let acl = match acl::ACL::get_file(proc_path, acl_type) {
        Ok(acl) => acl,
        // Don't bail if underlying endpoint does not support acls
        Err(Errno::EOPNOTSUPP) => {
            fs_feature_flags.remove(Flags::WITH_ACL);
            return Ok(());
        }
        // Don't bail if the endpoint cannot carry acls
        Err(Errno::EBADF) => return Ok(()),
        // Don't bail if there is no data
        Err(Errno::ENODATA) => return Ok(()),
        Err(err) => return Err(err).context("error while reading ACL"),
    };

    process_acl(metadata, acl, acl_type)
}

#[cfg(not(target_os = "macos"))]
fn process_acl(
    metadata: &mut Metadata,
    acl: acl::ACL,
    acl_type: acl::ACLType,
) -> Result<(), Error> {
    use pxar::format::acl as pxar_acl;
    use pxar::format::acl::{Group, GroupObject, Permissions, User};

    let mut acl_user = Vec::new();
    let mut acl_group = Vec::new();
    let mut acl_group_obj = None;
    let mut acl_default = None;
    let mut user_obj_permissions = None;
    let mut group_obj_permissions = None;
    let mut other_permissions = None;
    let mut mask_permissions = None;

    for entry in &mut acl.entries() {
        let tag = entry.get_tag_type()?;
        let permissions = entry.get_permissions()?;
        match tag {
            acl::ACL_USER_OBJ => user_obj_permissions = Some(Permissions(permissions)),
            acl::ACL_GROUP_OBJ => group_obj_permissions = Some(Permissions(permissions)),
            acl::ACL_OTHER => other_permissions = Some(Permissions(permissions)),
            acl::ACL_MASK => mask_permissions = Some(Permissions(permissions)),
            acl::ACL_USER => {
                acl_user.push(User {
                    uid: entry.get_qualifier()?,
                    permissions: Permissions(permissions),
                });
            }
            acl::ACL_GROUP => {
                acl_group.push(Group {
                    gid: entry.get_qualifier()?,
                    permissions: Permissions(permissions),
                });
            }
            _ => bail!("Unexpected ACL tag encountered!"),
        }
    }

    acl_user.sort();
    acl_group.sort();

    match acl_type {
        acl::ACL_TYPE_ACCESS => {
            // The mask permissions are mapped to the stat group permissions
            // in case that the ACL group permissions were set.
            // Only in that case we need to store the group permissions,
            // in the other cases they are identical to the stat group permissions.
            if let (Some(gop), true) = (group_obj_permissions, mask_permissions.is_some()) {
                acl_group_obj = Some(GroupObject { permissions: gop });
            }

            metadata.acl.users = acl_user;
            metadata.acl.groups = acl_group;
            metadata.acl.group_obj = acl_group_obj;
        }
        acl::ACL_TYPE_DEFAULT => {
            if user_obj_permissions.is_some()
                || group_obj_permissions.is_some()
                || other_permissions.is_some()
                || mask_permissions.is_some()
            {
                acl_default = Some(pxar_acl::Default {
                    // The value is set to UINT64_MAX as placeholder if one
                    // of the permissions is not set
                    user_obj_permissions: user_obj_permissions.unwrap_or(Permissions::NO_MASK),
                    group_obj_permissions: group_obj_permissions.unwrap_or(Permissions::NO_MASK),
                    other_permissions: other_permissions.unwrap_or(Permissions::NO_MASK),
                    mask_permissions: mask_permissions.unwrap_or(Permissions::NO_MASK),
                });
            }

            metadata.acl.default_users = acl_user;
            metadata.acl.default_groups = acl_group;
            metadata.acl.default = acl_default;
        }
        _ => bail!("Unexpected ACL type encountered"),
    }

    Ok(())
}

/// Note that our pattern lists are "positive". `MatchType::Include` means the file is included.
/// Since we are generating an *exclude* list, we need to invert this, so includes get a `'!'`
/// prefix.
fn generate_pxar_excludes_cli(patterns: &[MatchEntry]) -> Vec<u8> {
    use pathpatterns::MatchPattern;

    let mut content = Vec::new();

    for pattern in patterns {
        match pattern.match_type() {
            MatchType::Include => content.push(b'!'),
            MatchType::Exclude => (),
        }

        match pattern.pattern() {
            MatchPattern::Literal(lit) => content.extend(lit),
            MatchPattern::Pattern(pat) => content.extend(pat.pattern().to_bytes()),
        }

        if pattern.match_flags() == MatchFlag::MATCH_DIRECTORIES && content.last() != Some(&b'/') {
            content.push(b'/');
        }

        content.push(b'\n');
    }

    content
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::fs::File;
    use std::fs::OpenOptions;
    use std::io::{self, BufReader, Seek, SeekFrom, Write};
    use std::pin::Pin;
    use std::process::Command;
    use std::sync::mpsc;
    use std::task::{Context, Poll};

    use pbs_datastore::dynamic_index::DynamicIndexReader;
    use pxar::accessor::sync::FileReader;
    use pxar::encoder::SeqWrite;

    use crate::pxar::OverwriteFlags;
    use crate::pxar::extract::Extractor;

    use super::*;

    struct DummyWriter {
        file: Option<File>,
    }

    impl DummyWriter {
        fn new<P: AsRef<Path>>(path: Option<P>) -> Result<Self, Error> {
            let file = if let Some(path) = path {
                Some(
                    OpenOptions::new()
                        .read(true)
                        .write(true)
                        .truncate(true)
                        .create(true)
                        .open(path)?,
                )
            } else {
                None
            };
            Ok(Self { file })
        }
    }

    impl Write for DummyWriter {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            if let Some(file) = self.file.as_mut() {
                file.write_all(data)?;
            }
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            if let Some(file) = self.file.as_mut() {
                file.flush()?;
            }
            Ok(())
        }
    }

    impl SeqWrite for DummyWriter {
        fn poll_seq_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(self.as_mut().write(buf))
        }

        fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context) -> Poll<Result<(), io::Error>> {
            Poll::Ready(self.as_mut().flush())
        }
    }

    fn prepare<P: AsRef<Path>>(dir_path: P) -> Result<(), Error> {
        let dir = nix::dir::Dir::open(dir_path.as_ref(), OFlag::O_DIRECTORY, Mode::empty())?;

        let fs_magic = detect_fs_type(dir.as_raw_fd()).unwrap();
        let stat = nix::sys::stat::fstat(dir.as_raw_fd()).unwrap();
        let mut fs_feature_flags = Flags::from_magic(fs_magic);
        let metadata = get_metadata(
            dir.as_raw_fd(),
            &stat,
            fs_feature_flags,
            fs_magic,
            &mut fs_feature_flags,
            false,
        )?;

        let mut extractor = Extractor::new(
            dir,
            metadata.clone(),
            true,
            OverwriteFlags::empty(),
            fs_feature_flags,
        );

        let dir_metadata = Metadata {
            stat: pxar::Stat::default().mode(0o777u64).set_dir(),
            ..Default::default()
        };

        let file_metadata = Metadata {
            stat: pxar::Stat::default().mode(0o777u64).set_regular_file(),
            ..Default::default()
        };

        extractor.enter_directory(
            OsString::from("testdir".to_string()),
            dir_metadata.clone(),
            true,
        )?;

        let size = 1024 * 1024;
        let mut cursor = BufReader::new(std::io::Cursor::new(vec![0u8; size]));
        for i in 0..10 {
            extractor.enter_directory(
                OsString::from(format!("folder_{i}")),
                dir_metadata.clone(),
                true,
            )?;
            for j in 0..10 {
                cursor.seek(SeekFrom::Start(0))?;
                extractor.extract_file(
                    CString::new(format!("file_{j}").as_str())?.as_c_str(),
                    &file_metadata,
                    size as u64,
                    &mut cursor,
                    true,
                )?;
            }
            extractor.leave_directory()?;
        }

        extractor.leave_directory()?;

        Ok(())
    }

    // Use ./target/ instead of tempfile / std::env::temp_dir to keep the test
    // runnable in build environments where /tmp may not be writable.
    fn create_testdir(name: &str) -> Result<PathBuf, Error> {
        let mut testdir: PathBuf = String::from("./target/testout").into();
        testdir.push(std::module_path!());
        testdir.push(name);

        let _ = std::fs::remove_dir_all(&testdir);
        let _ = std::fs::create_dir_all(&testdir);

        Ok(testdir)
    }

    #[test]
    fn test_create_archive_with_reference() -> Result<(), Error> {
        let euid = unsafe { libc::geteuid() };
        let egid = unsafe { libc::getegid() };

        if euid != 1000 || egid != 1000 {
            // skip test, cannot create test folder structure with correct ownership
            return Ok(());
        }

        let mut testdir = create_testdir("test_create_archive_with_reference")?;

        prepare(testdir.as_path())?;

        let previous_payload_index = Some(DynamicIndexReader::new(File::open(
            "../tests/pxar/backup-client-pxar-data.ppxar.didx",
        )?)?);
        let metadata_archive = File::open("../tests/pxar/backup-client-pxar-data.mpxar").unwrap();
        let metadata_size = metadata_archive.metadata()?.len();
        let reader: MetadataArchiveReader = Arc::new(FileReader::new(metadata_archive));

        let rt = tokio::runtime::Runtime::new().unwrap();
        let (suggested_boundaries, _rx) = mpsc::channel();
        let (forced_boundaries, _rx) = mpsc::channel();

        rt.block_on(async move {
            testdir.push("testdir");
            let source_dir =
                nix::dir::Dir::open(testdir.as_path(), OFlag::O_DIRECTORY, Mode::empty()).unwrap();

            let fs_magic = detect_fs_type(source_dir.as_raw_fd()).unwrap();
            let stat = nix::sys::stat::fstat(source_dir.as_raw_fd()).unwrap();
            let mut fs_feature_flags = Flags::from_magic(fs_magic);

            let metadata = get_metadata(
                source_dir.as_raw_fd(),
                &stat,
                fs_feature_flags,
                fs_magic,
                &mut fs_feature_flags,
                false,
            )?;

            let writer = DummyWriter::new(Some("./target/backup-client-pxar-run.mpxar")).unwrap();
            let payload_writer = DummyWriter::new::<PathBuf>(None).unwrap();

            let mut encoder = Encoder::new(
                pxar::PxarVariant::Split(writer, payload_writer),
                &metadata,
                Some(&[]),
            )
            .await?;

            let mut archiver = Archiver {
                feature_flags: Flags::from_magic(fs_magic),
                fs_feature_flags: Flags::from_magic(fs_magic),
                fs_magic,
                callback: Box::new(|_| Ok(())),
                patterns: Vec::new(),
                catalog: None,
                path: PathBuf::new(),
                entry_counter: 0,
                entry_limit: 1024,
                current_st_dev: stat.st_dev,
                device_set: None,
                hardlinks: HashMap::new(),
                file_copy_buffer: vec::undefined(4 * 1024 * 1024),
                skip_e2big_xattr: false,
                skip_placeholders: false,
                skip_tm_excluded: false,
                forced_boundaries: Some(forced_boundaries),
                previous_payload_index,
                suggested_boundaries: Some(suggested_boundaries),
                cache: PxarLookaheadCache::new(None),
                last_reusable_offset: None,
                reuse_stats: ReuseStats::default(),
                split_archive: true,
            };

            let accessor = Accessor::new(pxar::PxarVariant::Unified(reader), metadata_size)
                .await
                .unwrap();
            let root = accessor.open_root().await.ok();
            archiver
                .archive_dir_contents(&mut encoder, root, source_dir, true)
                .await
                .unwrap();

            archiver
                .flush_cached_reusing_if_below_threshold(&mut encoder, false)
                .await
                .unwrap();

            encoder.finish().await.unwrap();
            encoder.close().await.unwrap();

            let status = Command::new("diff")
                .args([
                    "../tests/pxar/backup-client-pxar-expected.mpxar",
                    "./target/backup-client-pxar-run.mpxar",
                ])
                .status()
                .expect("failed to execute diff");
            assert!(status.success());

            Ok::<(), Error>(())
        })
    }

    /// Strictly-greater bookkeeping for [`Archiver::try_record_reusable_offset`]; mirrors the
    /// encoder's accumulated strict-monotonic-offset invariant on the read side.
    #[test]
    fn try_record_strictly_greater_accepts_increasing() {
        let mut last = None;
        assert!(super::try_record_strictly_greater(&mut last, 100));
        assert_eq!(last, Some(100));
        assert!(super::try_record_strictly_greater(&mut last, 200));
        assert_eq!(last, Some(200));
    }

    #[test]
    fn try_record_strictly_greater_rejects_equal_and_backwards() {
        let mut last = Some(200);
        // duplicate offset: previous archive recorded two distinct files at the same offset
        assert!(!super::try_record_strictly_greater(&mut last, 200));
        assert_eq!(last, Some(200), "rejected offset must not update state");
        // backwards offset: previous archive recorded the next file at a lower offset
        assert!(!super::try_record_strictly_greater(&mut last, 150));
        assert_eq!(last, Some(200));
    }

    #[test]
    fn try_record_strictly_greater_first_call_accepts_any_value() {
        let mut last = None;
        assert!(super::try_record_strictly_greater(&mut last, 0));
        assert_eq!(last, Some(0));
    }

    /// Pins `lookup_dynamic_entries`'s `end_offset` population to `dynamic_entry.end()`;
    /// any range-relative substitute would alias dedup-collided entries and resurrect
    /// the backwards-`PXAR_PAYLOAD_REF` bug class.
    #[test]
    fn lookup_dynamic_entries_pins_chunk_identity() {
        use pbs_datastore::dynamic_index::{DynamicIndexReader, DynamicIndexWriter};

        let testdir = create_testdir("lookup_dynamic_entries_pins_chunk_identity")
            .expect("Should be able to create test dir");
        let path = testdir.join("lookup_dynamic_entries.didx");
        let _ = std::fs::remove_file(&path);

        let mut writer = DynamicIndexWriter::create(&path).unwrap();
        let digest_a = [0xAAu8; 32];
        let digest_b = [0xBBu8; 32];
        // chunk 0: ends at 1024, digest A
        writer.add_chunk(1024, &digest_a).unwrap();
        // chunk 1: ends at 2048, digest B
        writer.add_chunk(2048, &digest_b).unwrap();
        // chunk 2: ends at 3072, digest A again - dedup collision (same content,
        // distinct position). This is the configuration the bug class lives on.
        writer.add_chunk(3072, &digest_a).unwrap();
        let _csum = writer.close().unwrap();

        let reader = DynamicIndexReader::open(&path).unwrap();
        let (indices, _start_padding, _end_padding) =
            super::lookup_dynamic_entries(&reader, &(0..3072)).unwrap();

        assert_eq!(indices.len(), 3);
        assert_eq!(indices[0].end_offset, 1024);
        assert_eq!(indices[1].end_offset, 2048);
        assert_eq!(indices[2].end_offset, 3072);

        // The dedup collision must NOT compare equal under same_indexed_chunk_as; this
        // is the predicate flush_cached_reusing_if_below_threshold relies on for the
        // absorb-vs-inject decision.
        assert_eq!(indices[0].digest, indices[2].digest);
        assert!(!indices[0].same_indexed_chunk_as(&indices[2]));
        assert!(indices[0].same_indexed_chunk_as(&indices[0]));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn lookup_dynamic_entries_range_end_check() {
        use pbs_datastore::dynamic_index::{DynamicIndexReader, DynamicIndexWriter};

        let testdir = create_testdir("lookup_dynamic_entries_range_end_check")
            .expect("Should be able to create test dir");
        let path = testdir.join("lookup_dynamic_entries.didx");
        let _ = std::fs::remove_file(&path);

        let mut writer = DynamicIndexWriter::create(&path).unwrap();
        writer.add_chunk(1024, &[0xAAu8; 32]).unwrap();
        writer.add_chunk(2048, &[0xBBu8; 32]).unwrap();
        writer.add_chunk(3072, &[0xCCu8; 32]).unwrap();
        let _csum = writer.close().unwrap();

        let reader = DynamicIndexReader::open(&path).unwrap();
        for (range, count, start_padding, end_padding) in [
            (0..1024, 1, 0, 0),
            (16..1024, 1, 16, 0),
            (0..1000, 1, 0, 24),
            (1024..2048, 1, 0, 0),
            (0..2048, 2, 0, 0),
            (0..2049, 3, 0, 1023),
        ] {
            let (indices, start, end) = super::lookup_dynamic_entries(&reader, &range).unwrap();
            assert_eq!(
                indices.len(),
                count,
                "incorrect chunk count: got {}, expected {count} for {range:?}",
                indices.len(),
            );
            assert_eq!(
                start, start_padding,
                "incorrect start padding: got {start}, expected {start_padding} for {range:?}"
            );
            assert_eq!(
                end, end_padding,
                "incorrect end padding: got {end}, expected {end_padding} for {range:?}"
            );
        }
    }

    /// Inversions that span cache ranges must be caught by the global tracking; a per-range
    /// implementation would have reset on flush and accepted the second offset, after which
    /// the encoder strict check would still abort the backup.
    #[test]
    fn try_record_strictly_greater_persists_across_resets() {
        let mut last = None;
        assert!(super::try_record_strictly_greater(&mut last, 1000));
        // a per-range implementation would have cleared `last` here on cache flush
        assert!(!super::try_record_strictly_greater(&mut last, 500));
        assert_eq!(last, Some(1000));
        assert!(super::try_record_strictly_greater(&mut last, 1500));
        assert_eq!(last, Some(1500));
    }
}
