//! How long ago something was, also if this computer slept in the meantime.

use std::time::{Duration, SystemTime};

use tokio::time::Instant;

/// A moment, by two clocks of this computer.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Since {
    /// Stands still while the computer sleeps.
    steady: Instant,
    /// Somebody can set it.
    wall: SystemTime,
}

impl Since {
    pub(crate) fn now() -> Self {
        Self {
            steady: Instant::now(),
            wall: SystemTime::now(),
        }
    }

    /// How long ago that was, at most.
    pub(crate) fn elapsed(&self) -> Duration {
        longest(self.steady.elapsed(), self.wall.elapsed().ok())
    }
}

/// `wall` is missing if that clock went back, and nothing is known then.
fn longest(steady: Duration, wall: Option<Duration>) -> Duration {
    wall.map_or(Duration::MAX, |wall| wall.max(steady))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_computer_that_slept_does_not_make_things_younger() {
        let seconds = Duration::from_secs;
        assert_eq!(longest(seconds(2), Some(seconds(2))), seconds(2));
        assert_eq!(longest(seconds(2), Some(seconds(9))), seconds(9));
        // The other clock was set.
        assert_eq!(longest(seconds(9), Some(seconds(2))), seconds(9));
        assert_eq!(longest(seconds(2), None), Duration::MAX);
        let mut since = Since::now();
        assert!(since.elapsed() < seconds(60));
        since.wall -= seconds(3600);
        assert!(since.elapsed() >= seconds(3600));
        since.wall += seconds(7200);
        assert_eq!(since.elapsed(), Duration::MAX);
    }
}
