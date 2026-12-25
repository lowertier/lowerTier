use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    sync::{
        Arc, OnceLock,
        mpsc::{Receiver, SyncSender, TrySendError, sync_channel},
    },
    thread,
};

use bytes::BytesMut;
use io_uring::{IoUring, opcode, squeue, types};
use tokio::sync::oneshot;

const RING_ENTRIES: u32 = 128;
const WORK_QUEUE_CAPACITY: usize = 1;

static ENABLED: OnceLock<bool> = OnceLock::new();

pub(crate) fn enabled() -> bool {
    *ENABLED.get_or_init(|| {
        std::env::var_os("LOWTIER_ENABLE_IO_URING_TUN").is_some_and(|value| value != "0")
    })
}

type CompletionResult = (io::Result<(usize, usize)>, Vec<BytesMut>, Vec<usize>);

struct Work {
    buffers: Vec<BytesMut>,
    indices: Vec<usize>,
    use_indices: bool,
    payload_offset: usize,
    completion: oneshot::Sender<CompletionResult>,
}

#[derive(Clone)]
pub(crate) struct IoUringTunWriter {
    sender: SyncSender<Work>,
    terminal_error: Arc<OnceLock<String>>,
    default_payload_offset: usize,
}

impl IoUringTunWriter {
    pub(crate) fn new(fd: RawFd, queue_index: usize, payload_offset: usize) -> io::Result<Self> {
        let fd = duplicate_fd(fd)?;
        let ring = IoUring::new(RING_ENTRIES)?;
        let (sender, receiver) = sync_channel(WORK_QUEUE_CAPACITY);
        let terminal_error = Arc::new(OnceLock::new());
        let worker_error = terminal_error.clone();
        thread::Builder::new()
            .name(format!("lowertier-tun-uring-{queue_index}"))
            .spawn(move || run_worker(ring, fd, receiver, worker_error))?;
        Ok(Self {
            sender,
            terminal_error,
            default_payload_offset: payload_offset,
        })
    }

    pub(crate) async fn submit(
        &self,
        buffers: Vec<BytesMut>,
    ) -> (io::Result<(usize, usize)>, Vec<BytesMut>) {
        let (result, buffers, _indices) = self
            .submit_work(buffers, Vec::new(), false, self.default_payload_offset)
            .await;
        (result, buffers)
    }

    pub(crate) async fn submit_selected(
        &self,
        buffers: Vec<BytesMut>,
        indices: Vec<usize>,
        payload_offset: usize,
    ) -> CompletionResult {
        self.submit_work(buffers, indices, true, payload_offset)
            .await
    }

    async fn submit_work(
        &self,
        buffers: Vec<BytesMut>,
        indices: Vec<usize>,
        use_indices: bool,
        payload_offset: usize,
    ) -> CompletionResult {
        if let Some(error) = self.terminal_error.get() {
            return (
                Err(io::Error::other(format!(
                    "io_uring TUN writer stopped: {error}"
                ))),
                buffers,
                indices,
            );
        }
        let (completion, result) = oneshot::channel();
        let work = Work {
            buffers,
            indices,
            use_indices,
            payload_offset,
            completion,
        };
        match self.sender.try_send(work) {
            Ok(()) => {}
            Err(TrySendError::Full(work)) => {
                return (
                    Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "io_uring TUN work queue is full",
                    )),
                    work.buffers,
                    work.indices,
                );
            }
            Err(TrySendError::Disconnected(work)) => {
                return (
                    Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "io_uring TUN worker is closed",
                    )),
                    work.buffers,
                    work.indices,
                );
            }
        }
        match result.await {
            Ok(result) => result,
            Err(_) => (
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "io_uring TUN worker dropped its completion",
                )),
                Vec::new(),
                Vec::new(),
            ),
        }
    }
}

fn duplicate_fd(fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: `dup` does not borrow the original descriptor after returning.
    let duplicated = unsafe { nix::libc::dup(fd) };
    if duplicated < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful `dup` returns a new descriptor owned by this call.
    Ok(unsafe { OwnedFd::from_raw_fd(duplicated) })
}

fn run_worker(
    mut ring: IoUring,
    fd: OwnedFd,
    receiver: Receiver<Work>,
    terminal_error: Arc<OnceLock<String>>,
) {
    while let Ok(work) = receiver.recv() {
        let Work {
            mut buffers,
            indices,
            use_indices,
            payload_offset,
            completion,
        } = work;
        let selected = use_indices.then_some(indices.as_slice());
        let result = submit_batch(
            &mut ring,
            fd.as_raw_fd(),
            &mut buffers,
            selected,
            payload_offset,
        );
        let failed = result.as_ref().err().map(ToString::to_string);
        let completion_closed = completion.send((result, buffers, indices)).is_err();
        if let Some(error) = failed {
            let _ = terminal_error.set(error);
            return;
        }
        if completion_closed {
            return;
        }
    }
}

fn resolve_buffer_index(selected: Option<&[usize]>, slot: usize) -> usize {
    match selected {
        Some(indices) => indices[slot],
        None => slot,
    }
}

fn submit_batch(
    ring: &mut IoUring,
    fd: RawFd,
    buffers: &mut [BytesMut],
    selected: Option<&[usize]>,
    payload_offset: usize,
) -> io::Result<(usize, usize)> {
    let count = match selected {
        Some(indices) => indices.len(),
        None => buffers.len(),
    };
    if count == 0 {
        return Ok((0, 0));
    }
    if count > RING_ENTRIES as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TUN batch exceeds io_uring depth",
        ));
    }

    // Validate all indices and slices before pushing any SQEs into the ring.
    for slot in 0..count {
        let buf_index = resolve_buffer_index(selected, slot);
        let buffer = buffers.get(buf_index).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "selected TUN packet index exceeds batch length",
            )
        })?;
        let payload = buffer.get(payload_offset..).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN packet is shorter than the io_uring payload offset",
            )
        })?;
        u32::try_from(payload.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "TUN packet exceeds u32"))?;
    }

    {
        let mut submission = ring.submission();
        for slot in 0..count {
            let buf_index = resolve_buffer_index(selected, slot);
            let payload = &buffers[buf_index][payload_offset..];
            let mut entry =
                opcode::Write::new(types::Fd(fd), payload.as_ptr(), payload.len() as u32)
                    .offset(u64::MAX)
                    .build()
                    .user_data(slot as u64);
            // Keep packets in the scheduler/GRO-selected order. Each write remains
            // an independent packet operation while one submit amortizes the
            // ring transition for the complete ready batch.
            if slot + 1 != count {
                entry = entry.flags(squeue::Flags::IO_HARDLINK);
            }
            // SAFETY: each buffer remains alive and immovable until all CQEs
            // are consumed below, and the ring has at least `RING_ENTRIES` SQEs.
            unsafe {
                submission.push(&entry).map_err(|_| {
                    io::Error::new(io::ErrorKind::WouldBlock, "io_uring SQ is full")
                })?;
            }
        }
    }

    ring.submit_and_wait(count)?;
    let mut completed = [false; RING_ENTRIES as usize];
    let mut remaining = count;
    let mut total_bytes = 0_usize;
    let mut first_error = None;
    while remaining != 0 {
        let mut made_progress = false;
        {
            let mut completion = ring.completion();
            for cqe in &mut completion {
                made_progress = true;
                let slot = usize::try_from(cqe.user_data()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid io_uring user data")
                })?;
                if slot >= count || completed[slot] {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "duplicate or out-of-range io_uring completion",
                    ));
                }
                completed[slot] = true;
                remaining -= 1;
                let result = cqe.result();
                if result < 0 {
                    if first_error.is_none() {
                        first_error = Some(io::Error::from_raw_os_error(-result));
                    }
                    continue;
                }
                let written = result as usize;
                let buf_index = resolve_buffer_index(selected, slot);
                let expected = buffers[buf_index].len().saturating_sub(payload_offset);
                if written != expected {
                    if first_error.is_none() {
                        first_error = Some(io::Error::new(
                            io::ErrorKind::WriteZero,
                            format!("partial TUN write through io_uring: {written} of {expected}"),
                        ));
                    }
                    continue;
                }
                total_bytes = total_bytes.saturating_add(written);
            }
        }
        if remaining != 0 && !made_progress {
            ring.submit_and_wait(remaining)?;
        }
    }
    if let Some(error) = first_error {
        Err(error)
    } else {
        Ok((total_bytes, count))
    }
}
