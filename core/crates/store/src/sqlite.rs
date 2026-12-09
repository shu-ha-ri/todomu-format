//! The records in one SQLite file: WAL, `synchronous = FULL`, every batch
//! one transaction, so the file always holds a consistent device.

use crate::{Record, StoreError, Write};
use rusqlite::{Connection, params};
use std::path::Path;

const SCHEMA_VERSION: i64 = 1;

fn io(e: rusqlite::Error) -> StoreError {
    StoreError::Io(e.to_string())
}

/// The store's records in a SQLite file, for native apps.
#[derive(Debug)]
pub struct SqliteFile {
    conn: Connection,
}

impl SqliteFile {
    /// Opens or creates the database. Set the platform's file protection
    /// on its directory (iOS: `completeUntilFirstUserAuthentication`).
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        Self::init(Connection::open(path).map_err(io)?)
    }

    /// A database in memory (tests).
    pub fn in_memory() -> Result<Self, StoreError> {
        Self::init(Connection::open_in_memory().map_err(io)?)
    }

    fn init(conn: Connection) -> Result<Self, StoreError> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA busy_timeout = 5000;",
        )
        .map_err(io)?;
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(io)?;
        match version {
            0 => conn
                .execute_batch(&format!(
                    "BEGIN;
                     CREATE TABLE records (
                         name  TEXT PRIMARY KEY,
                         value BLOB NOT NULL
                     ) WITHOUT ROWID;
                     PRAGMA user_version = {SCHEMA_VERSION};
                     COMMIT;"
                ))
                .map_err(io)?,
            SCHEMA_VERSION => {}
            v => {
                return Err(StoreError::Io(format!(
                    "database schema {v} is newer than this app"
                )));
            }
        }
        Ok(Self { conn })
    }

    /// Every record, in name order.
    pub fn load(&self) -> Result<Vec<Record>, StoreError> {
        let mut q = self
            .conn
            .prepare("SELECT name, value FROM records ORDER BY name")
            .map_err(io)?;
        q.query_map([], |r| {
            Ok(Record {
                name: r.get(0)?,
                value: r.get(1)?,
            })
        })
        .map_err(io)?
        .collect::<Result<_, _>>()
        .map_err(io)
    }

    /// Applies a batch in one transaction: all of it, or none.
    pub fn apply(&mut self, writes: &[Write]) -> Result<(), StoreError> {
        if writes.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction().map_err(io)?;
        {
            let mut put = tx
                .prepare_cached("INSERT OR REPLACE INTO records (name, value) VALUES (?1, ?2)")
                .map_err(io)?;
            let mut del = tx
                .prepare_cached("DELETE FROM records WHERE name = ?1")
                .map_err(io)?;
            for w in writes {
                match &w.value {
                    Some(v) => put.execute(params![w.name, v]).map_err(io)?,
                    None => del.execute(params![w.name]).map_err(io)?,
                };
            }
        }
        tx.commit().map_err(io)
    }
}
