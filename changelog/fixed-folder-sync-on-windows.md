On Windows, the hub and its clients now flush the folder to the disk after they replace a file that must survive a power cut, as on Linux. If the flush fails, the write reports the error.
