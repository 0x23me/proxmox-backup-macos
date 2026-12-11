#![cfg(target_os = "macos")]
use anyhow::Error;
use nix::fcntl::OFlag;
use nix::sys::stat::Mode;
use pbs_client::pxar::{darwin_archive::*, *};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::Cursor;
use std::os::darwin::fs::MetadataExt as DarwinMetadataExt;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

#[test]
fn native_archive_restore_roundtrip() -> Result<(), Error> {
    let sandbox = tempfile::tempdir()?;
    let source = sandbox.path().join("source");
    fs::create_dir(&source)?;
    let path = source.join("zażółć-🦀");
    fs::write(&path, vec![0x5a; 2 * 1024 * 1024 + 37])?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640))?;
    fs::hard_link(&path, source.join("hardlink"))?;
    symlink("zażółć-🦀", source.join("symlink"))?;
    let symlink_fd = unsafe {
        libc::open(
            std::ffi::CString::new(source.join("symlink").as_os_str().as_encoded_bytes())?.as_ptr(),
            libc::O_RDONLY | libc::O_SYMLINK | libc::O_CLOEXEC,
        )
    };
    assert!(symlink_fd >= 0);
    assert_eq!(unsafe { libc::fchmod(symlink_fd, 0o751) }, 0);
    unsafe {
        libc::close(symlink_fd);
    }
    fs::create_dir(source.join("nested"))?;
    fs::write(source.join("nested/empty"), [])?;
    let file = File::open(&path)?;
    let fd = file.as_raw_fd();
    for (name, value) in [
        ("user.test", vec![0, 255, 9, 0]),
        (
            "com.apple.FinderInfo",
            [b"TEXTttxt".as_slice(), &[0; 24]].concat(),
        ),
        (
            "com.apple.ResourceFork",
            (0..1024 * 1024 + 101).map(|i| (i % 251) as u8).collect(),
        ),
    ] {
        proxmox_sys::fs::xattr::fsetxattr(fd, &CString::new(name)?, &value)?;
    }
    assert_eq!(unsafe { libc::fchflags(fd, 0x8001) }, 0);
    let payloads = NativePayloads::new()?;
    let archive = sandbox.path().join("primary.pxar");
    let writer = pxar::PxarVariant::Unified(pxar::encoder::sync::StandardWriter::new(
        File::create(&archive)?,
    ));
    let dir = nix::dir::Dir::open(&source, OFlag::O_RDONLY | OFlag::O_DIRECTORY, Mode::empty())?;
    let runtime = tokio::runtime::Runtime::new()?;
    runtime.block_on(create_archive(
        dir,
        PxarWriters::new(writer, None),
        Flags::DEFAULT,
        |_| Ok(()),
        PxarCreateOptions {
            entries_max: ENCODER_MAX_ENTRIES,
            native_payloads: Some(payloads.clone()),
            ..Default::default()
        },
        None,
        None,
    ))?;
    let mut auxiliary = Vec::new();
    payloads.write_archive(&mut auxiliary)?;
    let restored_payloads = NativePayloads::new()?;
    let (count, bytes) = payloads.totals();
    unpack_payloads(
        pxar::decoder::Decoder::from_std(pxar::PxarVariant::Unified(Cursor::new(&auxiliary)))?,
        &restored_payloads,
        count,
        bytes,
    )?;
    let destination = sandbox.path().join("restored");
    let decoder =
        pxar::decoder::Decoder::from_std(pxar::PxarVariant::Unified(File::open(&archive)?))?;
    with_restore_payloads(Some(restored_payloads.clone()), || {
        extract_archive(
            decoder,
            &destination,
            Flags::DEFAULT,
            |_| {},
            PxarExtractOptions {
                match_list: &[],
                extract_match_default: true,
                allow_existing_dirs: false,
                overwrite_flags: OverwriteFlags::empty(),
                on_error: None,
                prelude_path: None,
            },
        )
    })?;
    let restored = destination.join("zażółć-🦀");
    assert_eq!(fs::read(&path)?, fs::read(&restored)?);
    assert_eq!(
        fs::read_link(destination.join("symlink"))?,
        std::path::Path::new("zażółć-🦀")
    );
    assert_eq!(
        fs::metadata(&restored)?.ino(),
        fs::metadata(destination.join("hardlink"))?.ino()
    );
    assert_eq!(
        fs::symlink_metadata(source.join("symlink"))?.mode(),
        fs::symlink_metadata(destination.join("symlink"))?.mode()
    );
    let target = File::open(&restored)?;
    let expected_stat = nix::sys::stat::fstat(fd)?;
    let actual_stat = nix::sys::stat::fstat(target.as_raw_fd())?;
    assert_eq!(expected_stat.st_mode, actual_stat.st_mode);
    assert_eq!(expected_stat.st_flags, actual_stat.st_flags);
    assert_eq!(
        (expected_stat.st_birthtime, expected_stat.st_birthtime_nsec),
        (actual_stat.st_birthtime, actual_stat.st_birthtime_nsec)
    );
    assert_eq!(
        (expected_stat.st_mtime, expected_stat.st_mtime_nsec),
        (actual_stat.st_mtime, actual_stat.st_mtime_nsec)
    );
    for name in [
        "user.test",
        "com.apple.FinderInfo",
        "com.apple.ResourceFork",
    ] {
        let name = CString::new(name)?;
        assert_eq!(
            proxmox_sys::fs::xattr::fgetxattr(fd, &name)
                .map_err(|e| anyhow::anyhow!("source {name:?}: {e}"))?,
            proxmox_sys::fs::xattr::fgetxattr(target.as_raw_fd(), &name)
                .map_err(|e| anyhow::anyhow!("restored {name:?}: {e}"))?
        );
    }
    // Reject a tampered auxiliary archive and incorrect resource budgets.
    assert!(
        unpack_payloads(
            pxar::decoder::Decoder::from_std(pxar::PxarVariant::Unified(Cursor::new(&auxiliary)))?,
            &NativePayloads::new()?,
            count,
            bytes - 1
        )
        .is_err()
    );
    let mut damaged = auxiliary;
    let middle = damaged.len() / 2;
    damaged[middle] ^= 1;
    assert!(
        unpack_payloads(
            pxar::decoder::Decoder::from_std(pxar::PxarVariant::Unified(Cursor::new(damaged)))?,
            &NativePayloads::new()?,
            count,
            bytes
        )
        .is_err()
    );
    Ok(())
}

/// Archives `source` with native metadata and extracts it into `destination`.
fn archive_and_extract(
    source: &std::path::Path,
    destination: &std::path::Path,
) -> Result<(), Error> {
    let scratch = tempfile::tempdir()?;
    let payloads = NativePayloads::new()?;
    let archive = scratch.path().join("primary.pxar");
    let writer = pxar::PxarVariant::Unified(pxar::encoder::sync::StandardWriter::new(
        File::create(&archive)?,
    ));
    let dir = nix::dir::Dir::open(source, OFlag::O_RDONLY | OFlag::O_DIRECTORY, Mode::empty())?;
    tokio::runtime::Runtime::new()?.block_on(create_archive(
        dir,
        PxarWriters::new(writer, None),
        Flags::DEFAULT,
        |_| Ok(()),
        PxarCreateOptions {
            entries_max: ENCODER_MAX_ENTRIES,
            native_payloads: Some(payloads.clone()),
            ..Default::default()
        },
        None,
        None,
    ))?;
    let mut auxiliary = Vec::new();
    payloads.write_archive(&mut auxiliary)?;
    let restored_payloads = NativePayloads::new()?;
    let (count, bytes) = payloads.totals();
    unpack_payloads(
        pxar::decoder::Decoder::from_std(pxar::PxarVariant::Unified(Cursor::new(&auxiliary)))?,
        &restored_payloads,
        count,
        bytes,
    )?;
    let decoder =
        pxar::decoder::Decoder::from_std(pxar::PxarVariant::Unified(File::open(&archive)?))?;
    with_restore_payloads(Some(restored_payloads), || {
        extract_archive(
            decoder,
            destination,
            Flags::DEFAULT,
            |_| {},
            PxarExtractOptions {
                match_list: &[],
                extract_match_default: true,
                allow_existing_dirs: false,
                overwrite_flags: OverwriteFlags::empty(),
                on_error: None,
                prelude_path: None,
            },
        )
    })
}

fn set_flags(path: &std::path::Path, flags: u32) -> Result<(), Error> {
    let path = CString::new(path.as_os_str().as_encoded_bytes())?;
    assert_eq!(
        unsafe { libc::chflags(path.as_ptr(), flags) },
        0,
        "chflags {path:?}"
    );
    Ok(())
}

/// macOS sets UF_TRACKED (0x40) on most documents. It belongs to the original inode, so a restore
/// leaves it out and keeps the user flags next to it, on files and on folders.
#[test]
fn restore_leaves_out_document_tracking() -> Result<(), Error> {
    const UF_HIDDEN: u32 = 0x8000;
    const UF_TRACKED: u32 = 0x40;
    let sandbox = tempfile::tempdir()?;
    let source = sandbox.path().join("source");
    fs::create_dir(&source)?;
    fs::write(source.join("tracked.txt"), b"tracked")?;
    fs::write(source.join("tracked-hidden.txt"), b"tracked and hidden")?;
    fs::create_dir(source.join("tracked-folder"))?;
    fs::write(source.join("tracked-folder/inside.txt"), b"inside")?;
    set_flags(&source.join("tracked.txt"), UF_TRACKED)?;
    set_flags(&source.join("tracked-hidden.txt"), UF_TRACKED | UF_HIDDEN)?;
    set_flags(&source.join("tracked-folder"), UF_TRACKED | UF_HIDDEN)?;
    // The fixture really carries the flags, so the test can't pass without exercising them.
    for (name, flags) in [
        ("tracked.txt", UF_TRACKED),
        ("tracked-hidden.txt", UF_TRACKED | UF_HIDDEN),
        ("tracked-folder", UF_TRACKED | UF_HIDDEN),
    ] {
        assert_eq!(
            fs::symlink_metadata(source.join(name))?.st_flags(),
            flags,
            "{name}"
        );
    }

    let destination = sandbox.path().join("restored");
    archive_and_extract(&source, &destination)?;

    for (name, contents, flags) in [
        ("tracked.txt", b"tracked".as_slice(), 0),
        (
            "tracked-hidden.txt",
            b"tracked and hidden".as_slice(),
            UF_HIDDEN,
        ),
        ("tracked-folder/inside.txt", b"inside".as_slice(), 0),
    ] {
        let restored = destination.join(name);
        assert_eq!(fs::read(&restored)?, contents, "{name}");
        assert_eq!(fs::symlink_metadata(&restored)?.st_flags(), flags, "{name}");
    }
    assert_eq!(
        fs::symlink_metadata(destination.join("tracked-folder"))?.st_flags(),
        UF_HIDDEN
    );
    Ok(())
}

#[test]
fn reject_destination_name_alias_before_truncation() -> Result<(), Error> {
    let sandbox = tempfile::tempdir()?;
    let probe = sandbox.path().join("probe");
    fs::write(&probe, b"probe")?;
    // This property is tested only when the mounted filesystem aliases case.
    if !sandbox.path().join("PROBE").exists() {
        return Ok(());
    }
    let mut archive = Vec::new();
    let root = pxar::Metadata {
        stat: pxar::Stat {
            mode: pxar::mode::IFDIR | 0o700,
            ..Default::default()
        },
        ..Default::default()
    };
    let regular = pxar::Metadata {
        stat: pxar::Stat {
            mode: pxar::mode::IFREG | 0o600,
            ..Default::default()
        },
        ..Default::default()
    };
    {
        use std::io::Write;
        let mut encoder = pxar::encoder::sync::Encoder::from_std(&mut archive, &root)?;
        {
            let mut file = encoder.create_file(&regular, "Case", 4)?;
            file.write_all(b"safe")?;
        }
        {
            let mut file = encoder.create_file(&regular, "case", 3)?;
            file.write_all(b"bad")?;
        }
        encoder.finish()?;
    }
    let decoder =
        pxar::decoder::Decoder::from_std(pxar::PxarVariant::Unified(Cursor::new(archive)))?;
    let destination = sandbox.path().join("collision");
    let result = extract_archive(
        decoder,
        &destination,
        Flags::DEFAULT & !Flags::WITH_OWNER,
        |_| {},
        PxarExtractOptions {
            match_list: &[],
            extract_match_default: true,
            allow_existing_dirs: true,
            overwrite_flags: OverwriteFlags::FILE,
            on_error: None,
            prelude_path: None,
        },
    );
    assert!(result.is_err());
    assert_eq!(fs::read(destination.join("Case"))?, b"safe");
    Ok(())
}

/// Darwin needs write permission to set an xattr, and macOS gives most files at least one
/// (com.apple.provenance, quarantine, tags), so read-only files (git objects, toolchains)
/// must get their mode after their attributes.
#[test]
fn read_only_files_with_attributes_restore() -> Result<(), Error> {
    let sandbox = tempfile::tempdir()?;
    let source = sandbox.path().join("source");
    fs::create_dir(&source)?;
    for (name, mode) in [("read-only", 0o444), ("read-only-executable", 0o555)] {
        let path = source.join(name);
        fs::write(&path, name)?;
        proxmox_sys::fs::xattr::fsetxattr(
            File::open(&path)?.as_raw_fd(),
            &CString::new("user.test")?,
            b"attribute",
        )?;
        fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
    }
    let destination = sandbox.path().join("restored");
    archive_and_extract(&source, &destination)?;
    for (name, mode) in [("read-only", 0o444), ("read-only-executable", 0o555)] {
        let restored = destination.join(name);
        assert_eq!(fs::read(&restored)?, name.as_bytes(), "{name}");
        assert_eq!(fs::metadata(&restored)?.mode() & 0o777, mode, "{name}");
        assert_eq!(
            proxmox_sys::fs::xattr::fgetxattr(
                File::open(&restored)?.as_raw_fd(),
                &CString::new("user.test")?
            )?,
            b"attribute",
            "{name}"
        );
    }
    Ok(())
}
