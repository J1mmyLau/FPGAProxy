/* Bare-metal firmware: everything in main RAM (loaded at its base by the LiteX BIOS). */
INCLUDE generated/output_format.ld
ENTRY(_start)
__DYNAMIC = 0;
INCLUDE generated/regions.ld

SECTIONS
{
	.text : {
		_ftext = .;
		*crt0*(.text)
		KEEP(*crt0*(.text))
		KEEP(*(.text.isr))
		*(.text .stub .text.* .gnu.linkonce.t.*)
		_etext = .;
	} > main_ram
	.rodata : {
		. = ALIGN(8);
		_frodata = .;
		*(.rodata .rodata.* .gnu.linkonce.r.*) *(.rodata1) *(.srodata .srodata.*)
		*(.got .got.*) *(.toc .toc.*)
		. = ALIGN(8);
		_erodata = .;
	} > main_ram
	.preinit_array : {
		. = ALIGN(8);
		PROVIDE_HIDDEN(__preinit_array_start = .);
		KEEP(*(SORT(.preinit_array.*))) KEEP(*(.preinit_array))
		PROVIDE_HIDDEN(__preinit_array_end = .);
	} > main_ram
	.init_array : {
		. = ALIGN(8);
		PROVIDE_HIDDEN(__init_array_start = .);
		KEEP(*(SORT(.init_array.*))) KEEP(*(.init_array))
		PROVIDE_HIDDEN(__init_array_end = .);
	} > main_ram
	.fini_array : {
		. = ALIGN(8);
		PROVIDE_HIDDEN(__fini_array_start = .);
		KEEP(*(SORT(.fini_array.*))) KEEP(*(.fini_array))
		PROVIDE_HIDDEN(__fini_array_end = .);
	} > main_ram
	.data : {
		. = ALIGN(8);
		_fdata = .;
		*(.data .data.* .gnu.linkonce.d.*) *(.data1)
		_gp = ALIGN(16);
		*(.sdata .sdata.* .gnu.linkonce.s.*)
		. = ALIGN(8);
		_edata = .;
	} > main_ram
	.bss (NOLOAD) : {
		. = ALIGN(8);
		_fbss = .;
		*(.dynsbss) *(.sbss .sbss.* .gnu.linkonce.sb.*) *(.scommon) *(.dynbss)
		*(.bss .bss.* .gnu.linkonce.b.*) *(COMMON)
		. = ALIGN(8);
		_ebss = .;
		_end = .;
	} > main_ram
}

/* Heap from _end, 64 KB stack at the top of main RAM, under the last 256 bytes: the record of the
 * last reset by the watchdog / a trap (router main.c), which survives the reset (the BIOS writes only
 * the first 2 MiB: SDRAM clock phase check, memory test). */
PROVIDE(_reset_rec = ORIGIN(main_ram) + LENGTH(main_ram) - 256);
PROVIDE(_fstack = _reset_rec - 16);
PROVIDE(_heap_start = _end);
PROVIDE(_heap_end = _fstack - 0x10000);
PROVIDE(_fdata_rom = LOADADDR(.data));
PROVIDE(_edata_rom = LOADADDR(.data) + SIZEOF(.data));
