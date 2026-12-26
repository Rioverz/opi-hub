`flash.program` now refuses an image built for a chip other than the session's target, before anything is erased or written. The reply is `flash_failed`, its message names both chips, and a retry does not help.
On some probes a requested SWD speed from 4000 to 4599 kHz now gets the fastest setting instead of 1800 kHz; that setting is now reported as 4000 kHz instead of 4600 kHz.
On RISC-V targets the GDB register list now includes `mscratch`.
On a CC23xx or CC27xx, a download that has to erase the whole chip now fails with `flash_failed`, before any erase, when the image does not hold every configuration sector.
