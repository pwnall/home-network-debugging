//! Writing the output, without waiting for whoever reads it.
//!
//! A pipe is full after some time if nobody reads from it, as when `less` stays on its first page. Captures and
//! monitors have to go on then, and signals have to end them. So the lines go to a queue, and a thread of its
//! own writes them.

use std::collections::VecDeque;
use std::future::pending;
use std::io::{self, ErrorKind, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use tokio::sync::Notify;

use super::signal;

/// How many bytes can wait to be written, before lines that can be left out are.
const MOST_WAITING: usize = 8 * 1024 * 1024;

/// How long to wait for a pipe that is full, and whose other users do not want to wait for it.
const PAUSE: Duration = Duration::from_millis(10);

/// How long to wait for whoever reads the output, when there is no time.
const SHORT_WAIT: Duration = Duration::from_secs(1);

static QUEUE: Queue = Queue::new();

static IN_A_HURRY: AtomicBool = AtomicBool::new(false);

/// Where a line goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    /// The result of a command.
    Output,
    /// Everything else.
    Notes,
}

/// Like `println!`, but does not wait, and does not panic when nobody reads the output any more.
macro_rules! out {
    ($($text:tt)*) => {
        $crate::cli::output::line($crate::cli::output::Stream::Output, format!($($text)*))
    };
}

/// Like `out!`, for what is not the result of a command.
macro_rules! note {
    ($($text:tt)*) => {
        $crate::cli::output::line($crate::cli::output::Stream::Notes, format!($($text)*))
    };
}

pub(super) use {note, out};

/// Starts the thread. Lines are written directly without it.
pub fn start() {
    let thread = thread::Builder::new().name("output".to_owned());
    if thread.spawn(|| QUEUE.write_all(write)).is_ok() {
        QUEUE.lock().has_writer = true;
    }
}

/// Writes a line.
pub fn line(stream: Stream, line: String) {
    QUEUE.push(stream, line);
}

/// Writes a line of the output, or leaves it out if too much is waiting. Returns whether it was written.
pub fn line_if_room(line: String) -> bool {
    QUEUE.push_if_room(line)
}

/// Writes a line of the output, as soon as there is room. Blocks the thread.
pub fn line_when_room(line: String) {
    QUEUE.push_when_room(line);
}

/// Has [`finish`] not wait long.
pub fn hurry() {
    IN_A_HURRY.store(true, Ordering::Relaxed);
}

/// Waits until everything is written, or the program is told to stop once more.
pub async fn finish() {
    let stop = async {
        match signal::stop() {
            Ok(stop) => stop.await,
            Err(_) => pending().await,
        }
    };
    let no_time = async {
        if IN_A_HURRY.load(Ordering::Relaxed) {
            tokio::time::sleep(SHORT_WAIT).await;
        } else {
            pending().await
        }
    };
    tokio::select! {
        () = QUEUE.drained() => {}
        _ = stop => {}
        () = no_time => {}
    }
}

/// Ends when nobody reads the output any more.
pub async fn closed() {
    tokio::select! {
        () = QUEUE.closed() => {}
        () = pipe_closed() => {}
    }
}

/// Ends when the output is a pipe, and its reader is gone. Other outputs only show that when written to.
async fn pipe_closed() {
    #[cfg(unix)]
    {
        use std::os::fd::AsFd;
        use std::os::unix::fs::FileTypeExt;
        use tokio::io::Interest;
        use tokio::net::unix::pipe::Sender;

        let open = || -> io::Result<Option<Sender>> {
            let output = std::fs::File::from(io::stdout().as_fd().try_clone_to_owned()?);
            if !output.metadata()?.file_type().is_fifo() {
                return Ok(None);
            }
            // Only watched, and still blocking: that also concerns the other users of the pipe.
            Sender::from_file_unchecked(output).map(Some)
        };
        if let Ok(Some(pipe)) = open()
            && pipe.ready(Interest::ERROR).await.is_ok()
        {
            return;
        }
    }
    pending().await
}

fn write(stream: Stream, line: &str) -> io::Result<()> {
    match stream {
        Stream::Output => write_whole(&mut io::stdout().lock(), line),
        Stream::Notes => write_whole(&mut io::stderr().lock(), line),
    }
}

/// Like [`Write::write_all`], for outputs that do not want to wait as well.
fn write_whole(output: &mut impl Write, line: &str) -> io::Result<()> {
    let mut rest = line.as_bytes();
    loop {
        let result = if rest.is_empty() {
            match output.flush() {
                Ok(()) => return Ok(()),
                Err(error) => Err(error),
            }
        } else {
            output.write(rest)
        };
        match result {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(count) => rest = rest.get(count..).unwrap_or_default(),
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) if error.kind() == ErrorKind::WouldBlock => thread::sleep(PAUSE),
            Err(error) => return Err(error),
        }
    }
}

/// Lines that wait to be written.
struct Queue {
    state: Mutex<State>,
    /// Told about new lines, and about new room.
    changed: Condvar,
    /// Told when no line is left.
    drained: Notify,
    /// Told when nobody reads the output any more.
    closed: Notify,
}

struct State {
    lines: VecDeque<(Stream, String)>,
    /// The bytes that wait, with those of the line that is being written.
    waiting: usize,
    has_writer: bool,
    is_closed: bool,
}

impl Queue {
    const fn new() -> Self {
        Self {
            state: Mutex::new(State {
                lines: VecDeque::new(),
                waiting: 0,
                has_writer: false,
                is_closed: false,
            }),
            changed: Condvar::new(),
            drained: Notify::const_new(),
            closed: Notify::const_new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn push(&self, stream: Stream, line: String) {
        self.add(self.lock(), stream, line);
    }

    fn push_if_room(&self, line: String) -> bool {
        let state = self.lock();
        let has_room = state.waiting < MOST_WAITING;
        if has_room {
            self.add(state, Stream::Output, line);
        }
        has_room
    }

    fn push_when_room(&self, line: String) {
        let mut state = self.lock();
        while state.waiting >= MOST_WAITING && state.has_writer {
            state = self.wait(state);
        }
        self.add(state, Stream::Output, line);
    }

    fn add(&self, mut state: MutexGuard<'_, State>, stream: Stream, mut line: String) {
        line.push('\n');
        if !state.has_writer {
            drop(state);
            // Nobody may read it.
            let _ = write(stream, &line);
            return;
        }
        state.waiting += line.len();
        state.lines.push_back((stream, line));
        self.changed.notify_all();
    }

    fn wait<'a>(&self, state: MutexGuard<'a, State>) -> MutexGuard<'a, State> {
        self.changed
            .wait(state)
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Writes lines, and waits for more of them, forever.
    fn write_all(&self, write: impl Fn(Stream, &str) -> io::Result<()>) -> ! {
        let mut state = self.lock();
        loop {
            let Some((stream, line)) = state.lines.pop_front() else {
                state = self.wait(state);
                continue;
            };
            let is_lost = stream == Stream::Output && state.is_closed;
            drop(state);
            let result = if is_lost {
                Ok(())
            } else {
                write(stream, &line)
            };
            state = self.lock();
            state.waiting = state.waiting.saturating_sub(line.len());
            self.changed.notify_all();
            if state.lines.is_empty() {
                self.drained.notify_waiters();
            }
            if stream == Stream::Output && result.is_err() {
                state.is_closed = true;
                self.closed.notify_waiters();
            }
        }
    }

    async fn drained(&self) {
        // Told from here on, so that nothing is missed.
        let drained = self.drained.notified();
        if self.lock().waiting > 0 {
            drained.await;
        }
    }

    async fn closed(&self) {
        let closed = self.closed.notified();
        if !self.lock().is_closed {
            closed.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::mpsc;

    const LONG: Duration = Duration::from_secs(30);

    /// A queue whose lines are written when they are asked for, and where.
    fn queue() -> (
        Arc<Queue>,
        mpsc::Receiver<(Stream, String)>,
        mpsc::Sender<bool>,
    ) {
        let queue = Arc::new(Queue::new());
        queue.lock().has_writer = true;
        let (written, lines) = mpsc::channel();
        let (result, results) = mpsc::channel();
        let writer = Arc::clone(&queue);
        thread::spawn(move || {
            writer.write_all(|stream, line| {
                written.send((stream, line.to_owned())).unwrap();
                // Blocks, like a pipe that nobody reads from.
                match results.recv() {
                    Ok(true) => Ok(()),
                    _ => Err(ErrorKind::BrokenPipe.into()),
                }
            })
        });
        (queue, lines, result)
    }

    #[tokio::test]
    async fn lines_are_written_in_order_and_nobody_waits() {
        let (queue, lines, results) = queue();
        let expected = [
            (Stream::Output, "1\n"),
            (Stream::Notes, "2\n"),
            (Stream::Output, "3\n"),
        ];
        for (stream, line) in expected {
            queue.push(stream, line.trim().to_owned());
        }
        let soon = Duration::from_millis(20);
        assert!(tokio::time::timeout(soon, queue.drained()).await.is_err());
        for (stream, line) in expected {
            results.send(true).unwrap();
            assert_eq!(lines.recv_timeout(LONG).unwrap(), (stream, line.to_owned()));
        }
        tokio::time::timeout(LONG, queue.drained()).await.unwrap();
        assert_eq!(queue.lock().waiting, 0);
        tokio::time::timeout(LONG, queue.drained()).await.unwrap();
    }

    #[test]
    fn lines_are_only_left_out_if_they_can_be() {
        let (queue, lines, results) = queue();
        let half = "x".repeat(MOST_WAITING / 2);
        assert!(queue.push_if_room(half.clone()));
        assert!(queue.push_if_room(half));
        assert!(!queue.push_if_room("left out".to_owned()));
        queue.push(Stream::Output, "report".to_owned());
        // As soon as there is room.
        let pushing = Arc::clone(&queue);
        let pushed = thread::spawn(move || pushing.push_when_room("event".to_owned()));
        for _ in 0..4 {
            results.send(true).unwrap();
        }
        pushed.join().unwrap();
        let lines: Vec<_> = (0..4)
            .map(|_| lines.recv_timeout(LONG).unwrap().1)
            .skip(2)
            .collect();
        assert_eq!(lines, ["report\n", "event\n"]);
    }

    #[tokio::test]
    async fn output_that_nobody_reads_is_not_written_any_more() {
        let (queue, lines, results) = queue();
        for line in ["1", "2", "3"] {
            queue.push(Stream::Output, line.to_owned());
        }
        queue.push(Stream::Notes, "note".to_owned());
        results.send(false).unwrap();
        results.send(true).unwrap();
        tokio::time::timeout(LONG, queue.closed()).await.unwrap();
        tokio::time::timeout(LONG, queue.drained()).await.unwrap();
        let lines: Vec<_> = lines.try_iter().map(|(_, line)| line).collect();
        assert_eq!(lines, ["1\n", "note\n"]);
    }

    #[test]
    fn outputs_that_do_not_wait_get_everything() {
        /// Takes a few bytes every other time.
        struct Slow(Vec<u8>, bool);
        impl Write for Slow {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.1 = !self.1;
                if self.1 {
                    return Err(ErrorKind::WouldBlock.into());
                }
                let taken = &bytes[..bytes.len().min(3)];
                self.0.extend(taken);
                Ok(taken.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut slow = Slow(Vec::new(), false);
        write_whole(&mut slow, "a longer line\n").unwrap();
        assert_eq!(slow.0, b"a longer line\n");
        assert!(write_whole(&mut [0_u8; 2].as_mut_slice(), "abc").is_err());
    }
}
