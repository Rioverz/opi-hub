"""Self-tests for the plain opi-hub guard: the tree passes, and a plain
listener or dial in code the crates build outside their tests is named

Run from opi-hub/tools: py -3 -m unittest hub_tests.test_plain_hub_guard -v
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from .guards import plain_hub

# Shipped code next to the same calls in its test items
PLANTED = """\
use crate::client::Client;

#[cfg(test)]
pub async fn connect(url: &str) -> Client {
    Client::open(url).await
}

#[cfg(any(test, feature = "test-support"))]
pub async fn dial(url: &str) {
    tokio_tungstenite::connect_async("ws://127.0.0.1:1").await;
}

pub async fn connect(url: &str) -> Client {
    // pub async fn connect( in a comment is no entry
    Client::open(url).await
}
"""


class PlainHubGuardTests(unittest.TestCase):
    def test_guard_passes_on_the_tree(self) -> None:
        self.assertEqual(plain_hub.plain_entries(plain_hub.ROOT), [])

    def test_guard_names_a_plain_entry(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "crates" / "opi-hub" / "src" / "start.rs"
            source.parent.mkdir(parents=True)
            source.write_text(PLANTED, encoding="utf-8")
            # The same text in a test file is no entry
            (source.parent / "tests.rs").write_text(PLANTED, encoding="utf-8")
            entries = plain_hub.plain_entries(root)
        self.assertEqual(entries, ["crates/opi-hub/src/start.rs:13: a public plain connect outside the tests"])

    def test_guard_names_a_plain_dial_outside_the_tests(self) -> None:
        dial = 'pub fn dial() {\n    tokio_tungstenite::connect_async("ws://127.0.0.1:1");\n}\n'
        self.assertEqual(plain_hub.file_entries(Path("crates/opi-client/src/dial.rs"), dial),
                         ["crates/opi-client/src/dial.rs:2: connect_async with a ws:// URL outside the tests"])

    def test_guard_names_a_plain_entry_under_a_platform_cfg(self) -> None:
        transport = "#[cfg(windows)]\npub fn plain() -> HubServer {\n    build()\n}\n"
        self.assertEqual(plain_hub.file_entries(plain_hub.TRANSPORT, transport),
                         ["crates/opi-hub/src/rpc/transport.rs:2: fn plain outside the tests"])


if __name__ == "__main__":
    unittest.main()
