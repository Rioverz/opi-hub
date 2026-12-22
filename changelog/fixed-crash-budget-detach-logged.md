A session ended by its third worker crash now says so in the hub log. The `worker_start_failed` code covers that case too: each session gets 2 crash rebuilds.
