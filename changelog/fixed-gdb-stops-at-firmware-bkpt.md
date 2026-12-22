GDB now stops when the firmware runs a `BKPT` instruction that GDB did not set, such as one at the end of an `assert`, and reports it as a SIGTRAP; before, GDB resumed at once and the core kept hitting the same `BKPT`.
The PC stays on the `BKPT`, so `continue` stops there again: step past it with `set $pc = $pc + 2`.
