When the worker reports `probe_failed` and the target state is known, as for a failed read, `session.target_recovered` now gives that reason. Before, it said `target_lost`.
