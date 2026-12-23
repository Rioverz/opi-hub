`flash.program` now erases every flash sector the image touches, whole, and no longer keeps the bytes the image does
not cover. Settings, a bootloader or other data that share a sector with the image are erased with it.
To keep those bytes, set the new `flash.program` option `restore_unwritten`.
