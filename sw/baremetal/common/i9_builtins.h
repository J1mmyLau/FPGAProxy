/* Forced include (-include) for the firmware. LiteX compiles with -fno-builtin, which makes every
 * memcpy / memset a call, even for 2 or 4 constant bytes (header fields, unaligned loads): through
 * the builtins, constant small sizes are expanded inline and all others still call the functions
 * (platform.c: word-wise, or the DMA copy engine for large copies). */
#if !defined(I9_BUILTINS_H) && !defined(__ASSEMBLER__)
#define I9_BUILTINS_H
#include <string.h>
#define memcpy(d, s, n) __builtin_memcpy((d), (s), (n))
#define memset(d, c, n) __builtin_memset((d), (c), (n))
#endif
