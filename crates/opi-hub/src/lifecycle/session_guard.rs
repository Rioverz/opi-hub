//! Session segment names, header line, budget and free-disk guards

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use opi_protocol::{SESSION_FILE_FORMAT, SegmentHeader, SessionFileName, SessionId};

use super::{FileLine, LOG_SEGMENT_METHOD, SessionFiles};

// Create or Roll Refusal
pub(super) enum Refusal {
    // Folder not listed (only this session loses its file)
    Unlisted(PathBuf, io::Error),
}

/// Completed file order (start, session, segment, closed current last)
pub(super) type CompletedKey = (u64, SessionId, u64);

// Completed session file the guards may delete
#[derive(Debug)]
pub(super) struct Completed {
    path: PathBuf,
    size: u64,
    // Delete failed once (counted, never tried again this run)
    undeletable: bool,
}

impl SessionFiles {
    // Run budget then free-disk guard before create or roll (oldest first)
    // Skip live files and unparsed names, build index at first call
    pub(super) fn make_room(&mut self) -> Result<(), Refusal> {
        if self.index.is_none() {
            self.build_index()?;
        }
        self.keep_budget();
        self.keep_floor();
        Ok(())
    }

    // Index completed files on disk (no file of this run open yet)
    fn build_index(&mut self) -> Result<(), Refusal> {
        let mut index = BTreeMap::new();
        let mut bytes = 0_u64;
        for (name, path, size) in list(&self.sessions_dir)? {
            let Some(file) = SessionFileName::parse(&name) else {
                continue;
            };
            bytes = bytes.saturating_add(size);
            index.insert(
                completed_key(file.start, file.session, file.segment),
                Completed {
                    path,
                    size,
                    undeletable: false,
                },
            );
        }
        self.index = Some(index);
        self.indexed_bytes = bytes;
        Ok(())
    }

    // Index file writer is done with (rolled segment or closed session)
    pub(super) fn index_completed(
        &mut self,
        start: u64,
        session: SessionId,
        segment: Option<u64>,
        size: u64,
    ) {
        let path = session_file(&self.sessions_dir, start, session, segment);
        let Some(index) = &mut self.index else {
            return;
        };
        index.insert(
            completed_key(start, session, segment),
            Completed {
                path,
                size,
                undeletable: false,
            },
        );
        self.indexed_bytes = self.indexed_bytes.saturating_add(size);
    }

    // Delete oldest completed files while total over budget
    // Nothing left to delete warns once until back at budget
    fn keep_budget(&mut self) {
        while self.total() > self.limits.budget {
            if !self.delete_oldest() {
                if !self.over_warned {
                    self.over_warned = true;
                    (self.warn)(&format!(
                        "session log: session files in {} total {} bytes, over the {} byte \
                         budget, with nothing left to delete; they are kept and written on",
                        self.sessions_dir.display(),
                        self.total(),
                        self.limits.budget
                    ));
                }
                return;
            }
        }
        self.over_warned = false;
    }

    // Indexed files plus open files (rolling segment included)
    fn total(&self) -> u64 {
        self.open.values().fold(self.indexed_bytes, |total, open| {
            total.saturating_add(open.size)
        })
    }

    // Below floor warn once, delete oldest until back at floor
    // Failed free-space read deletes nothing
    fn keep_floor(&mut self) {
        let Some(mut free) = self.free_space() else {
            return;
        };
        if free >= self.limits.free_floor {
            self.low_warned = false;
            return;
        }
        if !self.low_warned {
            self.low_warned = true;
            (self.warn)(&format!(
                "session log: {free} bytes free on the disk of {}, below the {} byte floor; \
                 deleting rolled and closed session log segments, oldest first",
                self.log_dir.display(),
                self.limits.free_floor
            ));
        }
        while free < self.limits.free_floor && self.delete_oldest() {
            let Some(now_free) = self.free_space() else {
                break;
            };
            free = now_free;
        }
    }

    // Delete oldest indexed file not undeletable (false when none left)
    // Failed delete warns, file kept and never tried again this run
    fn delete_oldest(&mut self) -> bool {
        let Some(index) = &mut self.index else {
            return false;
        };
        loop {
            let Some((&key, file)) = index.iter_mut().find(|(_, file)| !file.undeletable) else {
                return false;
            };
            match fs::remove_file(&file.path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => {
                    file.undeletable = true;
                    (self.warn)(&format!(
                        "session log: cannot delete {} ({error}); \
                         it is kept and not tried again this run",
                        file.path.display()
                    ));
                    continue;
                }
            }
            let size = file.size;
            index.remove(&key);
            self.indexed_bytes = self.indexed_bytes.saturating_sub(size);
            return true;
        }
    }

    // Log folder free space (None on failure, reported once per run)
    fn free_space(&mut self) -> Option<u64> {
        match (self.free_space)(&self.log_dir) {
            Ok(free) => {
                self.space_failing = false;
                Some(free)
            }
            Err(error) => {
                if !self.space_failing {
                    self.space_failing = true;
                    (self.warn)(&format!(
                        "session log: cannot read the free space of {} ({error}); \
                         no session log segment is deleted until it can",
                        self.log_dir.display()
                    ));
                }
                None
            }
        }
    }

    // Write segment header line
    pub(super) fn write_header(&mut self, session: SessionId, first_seq: u64) {
        let header = self.headers.get(&session);
        let line = FileLine::new(
            LOG_SEGMENT_METHOD,
            SegmentHeader {
                session_id: session,
                first_event_seq: first_seq,
                values: header.is_some_and(|header| header.values),
                target: header.and_then(|header| header.target.as_deref().cloned()),
                probe: header.and_then(|header| header.probe.as_deref().cloned()),
                format: SESSION_FILE_FORMAT,
            },
        );
        match serde_json::to_string(&line) {
            Ok(line) => {
                let text = format!("{line}\n");
                let len = u64::try_from(text.len()).unwrap_or(u64::MAX);
                self.write(session, text.as_bytes(), len);
            }
            Err(error) => (self.warn)(&format!(
                "session log: cannot render the segment header of {session} ({error})"
            )),
        }
    }
}

// Completed file order (closed current segment after its rolled ones)
fn completed_key(start: u64, session: SessionId, segment: Option<u64>) -> CompletedKey {
    (start, session, segment.unwrap_or(u64::MAX))
}

// Session file path (start-session.jsonl, rolled adds segment number)
pub(super) fn session_file(
    sessions_dir: &Path,
    start: u64,
    session: SessionId,
    segment: Option<u64>,
) -> PathBuf {
    let name = SessionFileName {
        start,
        session,
        segment,
    };
    sessions_dir.join(name.to_string())
}

// List dir entries of any type (name, path, metadata length)
fn list(dir: &Path) -> Result<Vec<(String, PathBuf, u64)>, Refusal> {
    let unlisted = |error| Refusal::Unlisted(dir.to_path_buf(), error);
    let mut entries = Vec::new();
    for entry in fs::read_dir(dir).map_err(unlisted)? {
        let entry = entry.map_err(unlisted)?;
        let path = entry.path();
        let size = entry
            .metadata()
            .map_err(|error| Refusal::Unlisted(path.clone(), error))?
            .len();
        entries.push((entry.file_name().to_string_lossy().into_owned(), path, size));
    }
    Ok(entries)
}
