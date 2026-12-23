The GDB door now answers a `qSupported` packet with no feature list, which the GDB protocol allows, with the usual
feature list. Before, the hub closed the connection.
