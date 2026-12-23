A `flash.program` with verify on, right after a `flash.erase` of main flash, no longer erases the same sectors
again, so it ends much sooner (0.1 s in place of 5 s on an STM32H743 over JTAG). A call in between that can write
flash or run the core, or verify off, makes it erase as before. If the flash changed under it, the program answers
`verify_failed`.
