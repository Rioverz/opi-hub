On a probe whose access port has no 8-bit transfers, a memory write whose start or end is not word aligned is now
refused `access_fault` with the target state known, the same answer as a write past the end of memory. Before, it
answered `target_operation_failed` with the target state uncertain. Nothing is written either way.
