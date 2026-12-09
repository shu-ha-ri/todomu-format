#![allow(dead_code)]

use todomu_crypto::{Identity, IdentitySeed};
use todomu_model::{DeviceId, ListId};
use todomu_sync::{Env, MemoryRelay, Received, Workspace};
use zeroize::Zeroizing;

/// Fixed, settable time and a simple deterministic byte stream.
#[derive(Debug)]
pub struct TestEnv {
    pub now_ms: u64,
    counter: u64,
}

impl Env for TestEnv {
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

/// 2026-11-04T09:00:00Z
pub const NOW_MS: u64 = 1_793_782_800_000;

pub type Dev = Workspace<TestEnv>;

pub fn test_env(seed: u8) -> TestEnv {
    TestEnv {
        now_ms: NOW_MS,
        counter: u64::from(seed),
    }
}

pub fn identity(person: u8) -> Identity {
    Identity::from_seed(IdentitySeed::from_bytes([person; 32]))
}

/// Device `n` of `person`. Devices of one person share an identity.
pub fn device_of(person: u8, n: u8) -> Dev {
    let env = TestEnv {
        now_ms: NOW_MS,
        counter: u64::from(person) * 1000 + u64::from(n),
    };
    Workspace::new(
        DeviceId::from_random_bytes([person, n, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        env,
        identity(person),
    )
}

pub fn device(person: u8) -> Dev {
    device_of(person, 0)
}

pub fn titles(d: &Dev) -> Vec<String> {
    let mut t: Vec<String> = d.snapshot().tasks.iter().map(|t| t.title.clone()).collect();
    t.sort();
    t
}

/// A list as a device's store holds it.
pub type Saved = (ListId, Zeroizing<Vec<u8>>, Vec<Received>);

pub fn saved(d: &Dev, list: ListId) -> Saved {
    (list, d.save_list(list).unwrap(), d.log(list).to_vec())
}

/// The device after its app was closed and opened again.
pub fn restart(d: &Dev, person: u8, env_seed: u8) -> Dev {
    restart_keeping(d, person, env_seed, Vec::new())
}

/// The same, with records of lists it no longer follows (`kept`) still in
/// its store.
pub fn restart_keeping(d: &Dev, person: u8, env_seed: u8, kept: Vec<Saved>) -> Dev {
    let mut lists: Vec<Saved> = d.lists().into_iter().map(|l| saved(d, l)).collect();
    lists.extend(kept);
    Workspace::restore(
        d.device(),
        test_env(env_seed),
        identity(person),
        &d.save_device(),
        lists,
    )
    .unwrap()
}

/// The server, plus helpers that sync devices through it.
#[derive(Default)]
pub struct Net {
    pub relay: MemoryRelay,
}

impl Net {
    /// Uploads the outbox, then pulls every followed list.
    pub fn sync(&mut self, d: &mut Dev) {
        let out = d.outbox().to_vec();
        // The relay's clock: the uploading device's (tests that need them
        // to differ append directly).
        let now = d.env().now_ms;
        for o in &out {
            self.relay
                .append(o.list, std::slice::from_ref(&o.entry), now);
        }
        d.acknowledge(out.len());
        for list in d.lists() {
            let entries = self.relay.fetch(list, d.cursor(list), usize::MAX);
            d.receive(list, entries);
            // The whole log is read: a declined list can be left now.
            d.caught_up(list, false);
        }
    }

    /// Syncs everyone until two rounds in a row send nothing (owners may
    /// add key maintenance as they learn about changes).
    pub fn settle(&mut self, devices: &mut [&mut Dev]) {
        let mut quiet = 0;
        for _ in 0..20 {
            let busy = devices.iter().any(|d| !d.outbox().is_empty());
            for d in devices.iter_mut() {
                self.sync(d);
            }
            quiet = if busy || devices.iter().any(|d| !d.outbox().is_empty()) {
                0
            } else {
                quiet + 1
            };
            if quiet == 2 {
                return;
            }
        }
        panic!("outbox did not drain");
    }
}
