Firmware semihosting console output: attach with the new `semihosting` option, then read the firmware's console text
with the new call `semihosting.read`. A firmware exit halts the core with the new stop reason `semihosting_exit`.
