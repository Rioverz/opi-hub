Characters outside ASCII that a firmware prints byte by byte with `SYS_WRITEC`, such as `°`, now arrive as sent. Before, each of their bytes became U+FFFD.
