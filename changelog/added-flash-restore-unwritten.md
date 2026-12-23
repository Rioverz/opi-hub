`flash.program` has a new option, `restore_unwritten` (default false), like probe-rs `--restore-unwritten`.
It keeps the bytes of each erased sector that the image does not cover.
A target whose flash erases only the whole chip refuses it before anything is erased.
