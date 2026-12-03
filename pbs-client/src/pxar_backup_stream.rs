use std::io::Write;
//use std::os::unix::io::FromRawFd;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex, mpsc};
use std::task::{Context, Poll};

use anyhow::{Error, format_err};
use futures::future::{AbortHandle, Abortable};
use futures::stream::Stream;
use nix::dir::Dir;
use nix::fcntl::OFlag;
use nix::sys::stat::Mode;
use tokio::sync::Notify;

use proxmox_async::blocking::TokioWriterAdapter;
use proxmox_io::StdChannelWriter;
use proxmox_log::debug;

use pbs_datastore::catalog::{BackupCatalogWriter, CatalogWriter};

use crate::inject_reused_chunks::InjectChunks;
use crate::pxar::create::PxarWriters;

/// Called with the archive-relative path of each entry before the archiver processes it.
///
/// The entry may still be skipped (for example if it vanished). In `metadata` change detection
/// mode, a file's contents may be read later, or not at all if reused from the previous snapshot.
pub type PxarEntryCallback = Box<dyn FnMut(&Path) + Send>;

/// Drop guard that notifies the backup streams when the archiver task ends.
///
/// The streams wait for this notification after their channel closes, so it must still fire if
/// the task panics or is aborted. When `report()` was not called, an error is stored so the
/// streams fail instead of ending with a truncated archive.
struct ArchiverFinished {
    result: Option<Result<(), Error>>,
    error: Arc<Mutex<Option<Error>>>,
    notifiers: [Arc<Notify>; 2],
}

impl ArchiverFinished {
    fn report(mut self, result: Result<(), Error>) {
        self.result = Some(result);
    }
}

impl Drop for ArchiverFinished {
    fn drop(&mut self) {
        let result = self.result.take().unwrap_or_else(|| {
            Err(if std::thread::panicking() {
                format_err!("pxar archiver panicked")
            } else {
                format_err!("pxar archiver was aborted")
            })
        });
        if let Err(err) = result {
            *self.error.lock().unwrap() = Some(err);
        }
        for notifier in &self.notifiers {
            notifier.notify_one();
        }
    }
}

/// Stream implementation to encode and upload .pxar archives.
///
/// The hyper client needs an async Stream for file upload, so we
/// spawn an extra thread to encode the .pxar data and pipe it to the
/// consumer.
pub struct PxarBackupStream {
    rx: Option<std::sync::mpsc::Receiver<Result<Vec<u8>, Error>>>,
    pub suggested_boundaries: Option<std::sync::mpsc::Receiver<u64>>,
    handle: Option<AbortHandle>,
    error: Arc<Mutex<Option<Error>>>,
    finished: bool,
    archiver_finished_notification: Arc<Notify>,
}

impl Drop for PxarBackupStream {
    fn drop(&mut self) {
        self.rx = None;
        self.handle.take().unwrap().abort();
    }
}

impl PxarBackupStream {
    #[cfg(target_os = "macos")]
    pub fn native_payloads(
        payloads: Arc<crate::pxar::darwin_archive::NativePayloads>,
    ) -> Result<Self, Error> {
        let (tx, rx) = std::sync::mpsc::sync_channel(10);
        let error = Arc::new(Mutex::new(None));
        let thread_error = error.clone();
        let notification = Arc::new(Notify::new());
        let thread_notification = notification.clone();
        let (handle, registration) = AbortHandle::new_pair();
        drop(registration);
        std::thread::Builder::new()
            .name("macos-payload-pxar".into())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    payloads.write_archive(std::io::BufWriter::with_capacity(
                        256 * 1024,
                        StdChannelWriter::new(tx),
                    ))
                }));
                let result = match result {
                    Ok(value) => value,
                    Err(_) => Err(anyhow::anyhow!("native payload encoder panicked")),
                };
                if let Err(failure) = result {
                    *thread_error.lock().unwrap() = Some(failure);
                }
                thread_notification.notify_one();
            })?;
        Ok(Self {
            rx: Some(rx),
            suggested_boundaries: None,
            handle: Some(handle),
            error,
            finished: false,
            archiver_finished_notification: notification,
        })
    }

    pub fn new<W: Write + Send + 'static>(
        dir: Dir,
        catalog: Option<Arc<Mutex<CatalogWriter<W>>>>,
        options: crate::pxar::PxarCreateOptions,
        boundaries: Option<mpsc::Sender<InjectChunks>>,
        separate_payload_stream: bool,
        mut on_entry: Option<PxarEntryCallback>,
    ) -> Result<(Self, Option<Self>), Error> {
        let buffer_size = 256 * 1024;

        let (tx, rx) = std::sync::mpsc::sync_channel(10);
        let writer = TokioWriterAdapter::new(std::io::BufWriter::with_capacity(
            buffer_size,
            StdChannelWriter::new(tx),
        ));
        let writer = pxar::encoder::sync::StandardWriter::new(writer);

        let (writer, payload_rx, suggested_boundaries_tx, suggested_boundaries_rx) =
            if separate_payload_stream {
                let (tx, rx) = std::sync::mpsc::sync_channel(10);
                let (suggested_boundaries_tx, suggested_boundaries_rx) = std::sync::mpsc::channel();
                let payload_writer = TokioWriterAdapter::new(std::io::BufWriter::with_capacity(
                    buffer_size,
                    StdChannelWriter::new(tx),
                ));
                (
                    pxar::PxarVariant::Split(
                        writer,
                        pxar::encoder::sync::StandardWriter::new(payload_writer),
                    ),
                    Some(rx),
                    Some(suggested_boundaries_tx),
                    Some(suggested_boundaries_rx),
                )
            } else {
                (pxar::PxarVariant::Unified(writer), None, None, None)
            };

        let error = Arc::new(Mutex::new(None));
        let stream_notifier = Arc::new(Notify::new());
        let stream_notification_receiver = stream_notifier.clone();
        let payload_stream_notifier = Arc::new(Notify::new());
        let payload_stream_notification_receiver = payload_stream_notifier.clone();
        let finished = ArchiverFinished {
            result: None,
            error: Arc::clone(&error),
            notifiers: [stream_notifier, payload_stream_notifier],
        };
        let handler = async move {
            let result = crate::pxar::create_archive(
                dir,
                PxarWriters::new(
                    writer,
                    catalog.map(|c| c as Arc<Mutex<dyn BackupCatalogWriter + Send>>),
                ),
                crate::pxar::Flags::DEFAULT,
                move |path| {
                    debug!("{:?}", path);
                    if let Some(on_entry) = on_entry.as_mut() {
                        on_entry(path);
                    }
                    Ok(())
                },
                options,
                boundaries,
                suggested_boundaries_tx,
            )
            .await;
            finished.report(result);
        };

        let (handle, registration) = AbortHandle::new_pair();
        let future = Abortable::new(handler, registration);
        tokio::spawn(future);

        let backup_stream = Self {
            rx: Some(rx),
            suggested_boundaries: None,
            handle: Some(handle.clone()),
            error: Arc::clone(&error),
            finished: false,
            archiver_finished_notification: stream_notification_receiver,
        };

        let backup_payload_stream = payload_rx.map(|rx| Self {
            rx: Some(rx),
            suggested_boundaries: suggested_boundaries_rx,
            handle: Some(handle),
            error,
            finished: false,
            archiver_finished_notification: payload_stream_notification_receiver,
        });

        Ok((backup_stream, backup_payload_stream))
    }

    pub fn open<W: Write + Send + 'static>(
        dirname: &Path,
        catalog: Option<Arc<Mutex<CatalogWriter<W>>>>,
        options: crate::pxar::PxarCreateOptions,
        boundaries: Option<mpsc::Sender<InjectChunks>>,
        separate_payload_stream: bool,
        on_entry: Option<PxarEntryCallback>,
    ) -> Result<(Self, Option<Self>), Error> {
        let dir = nix::dir::Dir::open(dirname, OFlag::O_DIRECTORY, Mode::empty())?;

        Self::new(
            dir,
            catalog,
            options,
            boundaries,
            separate_payload_stream,
            on_entry,
        )
    }
}

impl Stream for PxarBackupStream {
    type Item = Result<Vec<u8>, Error>;

    fn poll_next(self: Pin<&mut Self>, _cx: &mut Context) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.finished {
            // Channel has already been finished and eventual errors propagated,
            // early return to avoid blocking on further archiver finished notifications
            // by subsequent polls.
            return Poll::Ready(None);
        }
        {
            // limit lock scope
            let mut error = this.error.lock().unwrap();
            if let Some(err) = error.take() {
                return Poll::Ready(Some(Err(err)));
            }
        }

        match proxmox_async::runtime::block_in_place(|| this.rx.as_ref().unwrap().recv()) {
            Ok(data) => Poll::Ready(Some(data)),
            Err(_) => {
                // Wait for archiver to finish
                proxmox_async::runtime::block_on(this.archiver_finished_notification.notified());
                // Never block for archiver finished notification on subsequent calls.
                // Eventual error will already have been propagated.
                this.finished = true;

                let mut error = this.error.lock().unwrap();
                if let Some(err) = error.take() {
                    return Poll::Ready(Some(Err(err)));
                }
                Poll::Ready(None) // channel closed, no error
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use futures::StreamExt;

    use pbs_datastore::catalog::CatalogWriter;

    use super::PxarBackupStream;
    use crate::pxar::{ENCODER_MAX_ENTRIES, PxarCreateOptions};

    #[test]
    fn archiver_panic_fails_the_stream() {
        // ./target/ like the other pxar tests, as /tmp may not be writable in build environments
        let mut testdir = PathBuf::from("./target/testout");
        testdir.push(std::module_path!());
        let _ = std::fs::remove_dir_all(&testdir);
        std::fs::create_dir_all(&testdir).unwrap();
        std::fs::write(testdir.join("file"), b"data").unwrap();

        // the archiver panics when it adds the file to the poisoned catalog
        let catalog = Arc::new(Mutex::new(CatalogWriter::new(Vec::new()).unwrap()));
        let poison = Arc::clone(&catalog);
        let _ = std::thread::spawn(move || {
            let _guard = poison.lock().unwrap();
            panic!("poison the catalog");
        })
        .join();

        let runtime = tokio::runtime::Runtime::new().unwrap();
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        runtime.spawn(async move {
            let options = PxarCreateOptions {
                entries_max: ENCODER_MAX_ENTRIES,
                ..Default::default()
            };
            let (mut stream, _) =
                PxarBackupStream::open(&testdir, Some(catalog), options, None, false, None)
                    .unwrap();
            let mut error = None;
            while let Some(data) = stream.next().await {
                if let Err(err) = data {
                    error = Some(err.to_string());
                }
            }
            let _ = result_tx.send(error);
        });
        // Timeout and shutdown_background ensure a regression fails instead of hanging the test.
        let result = result_rx.recv_timeout(Duration::from_secs(60));
        runtime.shutdown_background();
        assert_eq!(result, Ok(Some("pxar archiver panicked".to_string())));
    }
}
