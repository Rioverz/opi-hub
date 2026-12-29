`flash.verify` compares flash with an image and writes nothing. It answers `verified` or `verify_failed`. When
probe-rs loads the flash algorithm to compare, target RAM is overwritten and a warning says so; run `debug.reset`
before `debug.run`. On a target that flashes with its own sequence, a warning says the core may be halted or reset.
A verify that only reads flash leaves the core as it was, and a verify that is refused or cancelled leaves the
core, RTT and the semihosting console as they were.
`affected_address` is the lowest address of the image. An ELF or HEX image does not use `base_address`; a warning says
so when the request names one.
