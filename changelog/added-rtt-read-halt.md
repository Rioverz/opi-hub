The result of `rtt.read` now has `read_halt_seq` once the hub has read all RTT text written before the latest halt, so a client knows when that text is complete.
