//! Fixed inputs every section uses: a settable clock and a seeded byte
//! stream (the same as the sync crate's tests), people and their devices.

use todomu_crypto::{Identity, IdentitySeed};
use todomu_model::DeviceId;
use todomu_sync::{Env, Workspace};

/// Fixed, settable time and a simple deterministic byte stream (a 64-bit
/// LCG; each byte is the top byte of the next state).
#[derive(Debug)]
pub struct FixedEnv {
    /// What the clock says, in ms since the Unix epoch.
    pub now_ms: u64,
    counter: u64,
}

impl Env for FixedEnv {
    fn now_ms(&mut self) -> u64 {
        self.now_ms
    }
    fn fill_random(&mut self, buf: &mut [u8]) {
        for b in buf {
            self.counter = self
                .counter
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (self.counter >> 56) as u8;
        }
    }
}

/// 2026-11-04T09:00:00Z, the time every vector is made at.
pub const NOW_MS: u64 = 1_793_782_800_000;

/// A device of one of the fixed people.
pub type Dev = Workspace<FixedEnv>;

/// The byte stream seeded with `seed`.
pub fn fixed_env(seed: u64) -> FixedEnv {
    FixedEnv {
        now_ms: NOW_MS,
        counter: seed,
    }
}

/// Person `n`'s identity seed: 32 bytes of `n`.
pub fn seed_of(person: u8) -> IdentitySeed {
    IdentitySeed::from_bytes([person; 32])
}

/// Person `n`'s identity, from [`seed_of`].
pub fn identity(person: u8) -> Identity {
    Identity::from_seed(seed_of(person))
}

/// Device `n` of `person`: its id is `person ‖ n ‖ 14 zero bytes`, its
/// byte stream seeded with `person * 1000 + n`.
pub fn device_of(person: u8, n: u8) -> Dev {
    let mut id = [0u8; 16];
    id[0] = person;
    id[1] = n;
    Workspace::new(
        DeviceId::from_random_bytes(id),
        fixed_env(u64::from(person) * 1000 + u64::from(n)),
        identity(person),
    )
}

/// Device 0 of `person` ([`device_of`]).
pub fn device(person: u8) -> Dev {
    device_of(person, 0)
}
