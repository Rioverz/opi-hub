One request message is at most 16 MiB, so a `flash.program` image or a `debug.load_debug_info` ELF holds about
12 MiB. opi-client now refuses a longer request with an error instead of losing its connection.
