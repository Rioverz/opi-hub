A semihosting string (`SYS_WRITE0`) that ends less than 128 bytes before the end of readable memory is now printed. Before, it was dropped and counted in `unsupported`.
