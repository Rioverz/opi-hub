`flash.program` takes `chip_erase`, which erases the whole chip before the write, like probe-rs `--chip-erase`.
`flash.erase` takes `erase_all`, which erases every flash region and not only main flash. The session status lists those regions first, in `erase_all_regions`.
A chip erase may now take as long as probe-rs allows it, at least 300 s, before the hub gives up on it.
