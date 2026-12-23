A client that closes its connection cleanly is in most cases no longer logged as `lost, send failed` when the hub
had one more message to send it. A client gone without a clean close is still logged as lost.
