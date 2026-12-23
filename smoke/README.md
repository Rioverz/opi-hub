# Hub smoke test

This overwrites the firmware on your board: use a test board. The runner checks the chip id, then flashes the smoke image into the first flash page (sector) and runs every case on it. It does not keep a copy of what was there.

The runner is for Linux and macOS; nobody has run it on macOS yet. It stops the hub through its process group and runs the worker by its Unix name, so it does not run on Windows.

Run: put the GNU Arm toolchain (`arm-none-eabi-gcc`) on PATH, as each run builds the image from `fw/`. Copy `local.example.toml` to `local.toml`, name your probe, then `python3 smoke/run.py --board <name> --hub <opi-hub binary>`. The last line it prints is the record; see `run.py`.

The output folder (`smoke-out/` by default) holds the hub's access key and its action log, which names your probe by serial: keep it on your PC.
