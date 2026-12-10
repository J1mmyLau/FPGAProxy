/*
 * linux.bin loader for the i9plus router SoC (RV32, position independent).
 *
 * The LiteX BIOS loads linux.bin at MAIN_RAM_BASE (serialboot, TFTP "boot.bin" or SPI flash
 * flashboot) and jumps to its first byte in M-mode with interrupts disabled. linux.bin is:
 *
 *     +0x0000  this loader (+ header filled by mkimage.py)
 *     +KOFF    Linux Image (with built-in initramfs)
 *     +DOFF    DTB
 *     +SOFF    OpenSBI fw_jump.bin
 *
 * On RV32 the kernel has to sit at the very start of RAM, which is where linux.bin itself is
 * loaded. So the loader first copies itself to the integrated SRAM, moves OpenSBI and the DTB to
 * the top of RAM, slides the kernel down to MAIN_RAM_BASE and finally enters OpenSBI with
 * a0 = hartid (0), a1 = DTB address (fw_jump then boots Linux at MAIN_RAM_BASE in S-mode).
 *
 * Build: riscv64-unknown-elf-gcc -march=rv32i -mabi=ilp32 -nostdlib -DRELOC_ADDR=0x10000000 ...
 */

/* Header field offsets (relative to the "header" label). */
#define HDR_KERNEL_OFF   0x08
#define HDR_KERNEL_SIZE  0x0c
#define HDR_KERNEL_DST   0x10
#define HDR_DTB_OFF      0x14
#define HDR_DTB_SIZE     0x18
#define HDR_DTB_DST      0x1c
#define HDR_SBI_OFF      0x20
#define HDR_SBI_SIZE     0x24
#define HDR_SBI_DST      0x28

#ifndef RELOC_ADDR
#define RELOC_ADDR 0x10000000   /* Integrated SRAM base. */
#endif

    .option norvc
    .option norelax
    .section .text
    .globl _start
_start:
    j       entry

    .balign 8
header:                         /* Patched by mkimage.py (little endian words). */
    .ascii  "I9LXBOOT"          /* +0x00 magic */
    .word   0, 0, 0             /* +0x08 kernel: offset, size, destination */
    .word   0, 0, 0             /* +0x14 dtb:    offset, size, destination */
    .word   0, 0, 0             /* +0x20 sbi:    offset, size, destination */

entry:
    csrw    mie, zero
    lla     s0, _start          /* s0 = load address of linux.bin (MAIN_RAM_BASE). */
    li      s1, RELOC_ADDR      /* s1 = relocated loader. */

    /* Stage 1: copy [_start, _end) to SRAM and continue from there. */
    mv      a0, s1
    mv      a1, s0
    lla     a2, _end
    sub     a2, a2, s0
    jal     ra, copy
    fence
    fence.i
    lla     t0, stage2
    sub     t0, t0, s0
    add     t0, t0, s1
    jr      t0

stage2:
    lla     s2, header          /* Header inside the SRAM copy. */

    /* OpenSBI -> top of RAM (destination is above the end of linux.bin). */
    lw      a0, HDR_SBI_DST(s2)
    lw      a1, HDR_SBI_OFF(s2)
    add     a1, a1, s0
    lw      a2, HDR_SBI_SIZE(s2)
    jal     ra, copy

    /* DTB -> just below OpenSBI. */
    lw      a0, HDR_DTB_DST(s2)
    lw      a1, HDR_DTB_OFF(s2)
    add     a1, a1, s0
    lw      a2, HDR_DTB_SIZE(s2)
    jal     ra, copy

    /* Kernel -> MAIN_RAM_BASE (dst < src: an ascending copy is safe with the overlap). */
    lw      a0, HDR_KERNEL_DST(s2)
    lw      a1, HDR_KERNEL_OFF(s2)
    add     a1, a1, s0
    lw      a2, HDR_KERNEL_SIZE(s2)
    jal     ra, copy

    fence
    fence.i

    /* Enter OpenSBI: a0 = hartid, a1 = FDT, a2 = 0. */
    li      a0, 0
    lw      a1, HDR_DTB_DST(s2)
    li      a2, 0
    lw      t0, HDR_SBI_DST(s2)
    jr      t0

/* copy: a0 = dst, a1 = src, a2 = length in bytes (word aligned src/dst). Clobbers t0, t1. */
copy:
    addi    a2, a2, 3
    andi    a2, a2, -4
    add     t1, a1, a2
1:
    bgeu    a1, t1, 2f
    lw      t0, 0(a1)
    sw      t0, 0(a0)
    addi    a0, a0, 4
    addi    a1, a1, 4
    j       1b
2:
    ret

    .balign 4
_end:
