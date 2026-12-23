/* Hub smoke test image: memory layout

   Flash: the image stays inside the first 2 KiB, the smallest first flash page of the
   boards, so flashing it erases only that page; flash-path writes the page's last 32 bytes.
   RAM: 16 KiB from 0x20000000, the smallest RAM of the boards, the mode block first. */

ENTRY(reset_handler)

MEMORY
{
    flash (rx) : org = 0x08000000, len = 2k
    ram   (rw) : org = 0x20000000, len = 16k
}

_estack = ORIGIN(ram) + LENGTH(ram);

SECTIONS
{
    .vectors : { KEEP(*(.vectors)) } > flash
    .text : { *(.text*) *(.rodata*) } > flash
    .data : { *(.data*) } > ram AT > flash
    .mode (NOLOAD) : { KEEP(*(.mode)) } > ram
    .bss (NOLOAD) : { _sbss = .; *(.bss*) *(COMMON) . = ALIGN(4); _ebss = .; } > ram
    /DISCARD/ : { *(.ARM.exidx*) *(.comment) }
}

ASSERT(SIZEOF(.data) == 0, "smoke: .data must stay empty")
ASSERT(ADDR(.vectors) == 0x08000000, "smoke: vector table not at 0x08000000")
ASSERT(ADDR(.mode) == 0x20000000, "smoke: mode block not at 0x20000000")
ASSERT(SIZEOF(.vectors) + SIZEOF(.text) <= 2k - 32, "smoke: the image reaches the last 32 bytes of the page")
