# Session files and logs

This page describes the files the hub writes, how large they may grow, and how to change the limit. It is for people who replay sessions, run long soaks, or tune disk use.

The log directory is the one `hub.status` reports as `log_dir`.

## What is in it

- **`hub.log`**: the hub's own lines and its workers' stderr. At 8 MiB it rolls over once, to `hub.log.1`.
- **`sessions/<start>-<session id>.jsonl`**: one file per session. `<start>` is the first event's Unix time in milliseconds.

## Session file format

Every event other than a memory read is one line, exactly the `session.*` notification a subscriber receives.

- A memory read is one `log.read` line (its `issued` and `result` together), and only when its value changed. Reads that return the value last logged for their address and length fold into one `log.read_repeated` line with a count.
- At 8 MiB the file rolls into numbered segments, `.jsonl.1`, `.jsonl.2` and on, oldest first. Each file and each rolled segment starts with a `log.segment` header: `session_id`, `first_event_seq`, `values` (whether values are logged), target, probe, and `format` (the file format number). [`CONTRACTS.md`](CONTRACTS.md) section 10 is the readers' contract.
- Memory data and register values are left out unless the hub is started with `--log-values`. A replay that needs them needs that flag.
- The lines are written off the hub's lock, with up to 32 MiB waiting. Past that, a session's lines are dropped and one `log.gap` line (`from_event_seq`, `to_event_seq`, `count`) marks where.
- RTT text never enters a session file. `log.rtt` lines record each RTT subscribe and unsubscribe and, at most once a second while anyone subscribes, the bytes drained and dropped.

## Size limit

Session files are kept under a total size limit, 2 GiB by default. Before a segment is made, two guards run in turn. Each deletes completed files (rolled segments and closed sessions' files, earlier runs included), oldest first:

1. While all session files total more than the limit.
2. Then, if the log folder's disk has less than 1 GiB free, until it is back at 1 GiB.

A live session's current segment and any name that is not a session file are never deleted. The total can therefore pass the limit by the live current segments, each at most 8 MiB.

These deletes are silent. The hub warns once when it is over the limit with nothing left to delete, and once when the disk falls below 1 GiB. A file that cannot be deleted is warned about once and skipped for the rest of the run. If a rollover fails, the session files stop for the run, and `hub.status` lists the stopped sink (`hub` or `session`) under `logging`.

## Change the limit

Set the limit in `hub-config.json` in the hub data folder (the state folder). The limit's key is `logging.session_files.max_total_bytes`, an integer of at least 8 MiB. Without the file the default holds.

The file is read strictly: an unknown key, a bad value or bad JSON refuses the start, naming the file and the key. For a soak that keeps 10 GiB:

```json
{"logging": {"session_files": {"max_total_bytes": 10737418240}}}
```

## The action log

`actions.jsonl` is in the hub's state folder (`--data-dir` when set). Previous files are `actions.jsonl.1` (newest) and up; the oldest is replaced when the kept count is reached.

## See also

- [Running the hub](run.md), for `--log-values` and `--data-dir`.
- [Privacy](privacy.md), for which files hold the probe serial.
- The [README](../README.md).
