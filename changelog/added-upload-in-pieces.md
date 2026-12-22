A file larger than one request now goes to opi-hub in pieces with the new `upload.*` calls, and `flash.program` and
`debug.load_debug_info` take that `upload` in place of the inline bytes. opi-client sends one with `Client::upload`.
