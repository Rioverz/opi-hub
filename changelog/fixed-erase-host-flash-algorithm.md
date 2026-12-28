On a target whose flash algorithm runs on the host, `flash.erase` is now refused -32012 `unsupported_operation` before
the target is touched, and the message says erase is not supported there. This covers the main flash, range and full
erases on GD32H7, and the main flash and range erases on CC23xx. Before, the erase reset the core and started it at
address 0, where no erase routine is; on GD32H7 it failed after up to 30 s, or could report success with nothing erased.
