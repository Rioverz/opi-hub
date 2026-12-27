`rtt.read` takes `raw: true` to also return the bytes as they came, base64 in `data`, with no unfinished UTF-8 character held back, for binary streams such as defmt.
