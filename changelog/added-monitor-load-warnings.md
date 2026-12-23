New GDB command `monitor load-warnings`: it prints the warning lines of the last `load` on this connection. When the
reset halt after a load fails, the load still answers OK, and the failure is now one of those lines, so you can see
that the core may be running.
