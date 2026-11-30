//! Signals that tell the program to stop.

use std::io;

/// Who told the program to stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// Somebody at the terminal, who can do it again.
    Person,
    /// Something that expects the program to end. Or the terminal is gone.
    System,
}

/// Ends when the program is told to stop. Signals count from the time of the call. From then on, they do not end
/// the program by themselves any more.
pub fn stop() -> io::Result<impl Future<Output = Stop>> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut terminate = signal(SignalKind::terminate())?;
        let mut hangup = signal(SignalKind::hangup())?;
        Ok(async move {
            tokio::select! {
                _ = interrupt.recv() => Stop::Person,
                _ = terminate.recv() => Stop::System,
                _ = hangup.recv() => Stop::System,
            }
        })
    }
    #[cfg(not(unix))]
    Ok(async {
        let _ = tokio::signal::ctrl_c().await;
        Stop::Person
    })
}
