An RTT subscribe that names the exact control block address the session's RAM or range scan found now joins the
session instead of being refused. It reads the session's scan, so if the hub later loses the block and its scan finds
another one, it reads that block, like a subscriber that named no block.
A subscribe for any other block is still refused, and the refusal now names the block the session uses.
