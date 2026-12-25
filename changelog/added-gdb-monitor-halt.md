GDB `monitor halt` now stops the chip, as `opi debug halt` does, and answers `Target halted`. GDB is not told that the chip stopped: run `maintenance flush register-cache` to see its registers.
