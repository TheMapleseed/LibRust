/* Purelibc declarative C ABI header: <stdbit.h>
 * C23 §7.18 bit and byte utilities — provided as static inlines via
 * compiler built-ins so no library link is needed. */
#ifndef _STDBIT_H
#define _STDBIT_H

#include <limits.h>
#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ── Helper: width-of-type (number of value bits) ── */
#define __stdc_bit_width_of(T) (sizeof(T) * CHAR_BIT)

/* ══════════════════════════════════════════════════════════════════
 * Per-width static inline functions (unsigned char / short / int /
 * long / long-long variants).
 * Each is defined with an _uc / _us / _ui / _ul / _ull suffix.
 * ══════════════════════════════════════════════════════════════════ */

/* ── stdc_leading_zeros ── */
static __inline__ unsigned int stdc_leading_zeros_uc(unsigned char x)
    { return x ? (unsigned)(__builtin_clz((unsigned)x) - (CHAR_BIT*(sizeof(unsigned)-1))) : CHAR_BIT; }
static __inline__ unsigned int stdc_leading_zeros_us(unsigned short x)
    { return x ? (unsigned)(__builtin_clz((unsigned)x) - (CHAR_BIT*(sizeof(unsigned)-sizeof(unsigned short)))) : (unsigned)(CHAR_BIT*sizeof(unsigned short)); }
static __inline__ unsigned int stdc_leading_zeros_ui(unsigned int x)
    { return x ? (unsigned)__builtin_clz(x) : (unsigned)(CHAR_BIT*sizeof(unsigned int)); }
static __inline__ unsigned int stdc_leading_zeros_ul(unsigned long x)
    { return x ? (unsigned)__builtin_clzl(x) : (unsigned)(CHAR_BIT*sizeof(unsigned long)); }
static __inline__ unsigned int stdc_leading_zeros_ull(unsigned long long x)
    { return x ? (unsigned)__builtin_clzll(x) : (unsigned)(CHAR_BIT*sizeof(unsigned long long)); }

/* ── stdc_leading_ones ── */
static __inline__ unsigned int stdc_leading_ones_uc(unsigned char x)
    { return stdc_leading_zeros_uc((unsigned char)~x); }
static __inline__ unsigned int stdc_leading_ones_us(unsigned short x)
    { return stdc_leading_zeros_us((unsigned short)~x); }
static __inline__ unsigned int stdc_leading_ones_ui(unsigned int x)
    { return stdc_leading_zeros_ui(~x); }
static __inline__ unsigned int stdc_leading_ones_ul(unsigned long x)
    { return stdc_leading_zeros_ul(~x); }
static __inline__ unsigned int stdc_leading_ones_ull(unsigned long long x)
    { return stdc_leading_zeros_ull(~x); }

/* ── stdc_trailing_zeros ── */
static __inline__ unsigned int stdc_trailing_zeros_uc(unsigned char x)
    { return x ? (unsigned)__builtin_ctz((unsigned)x) : CHAR_BIT; }
static __inline__ unsigned int stdc_trailing_zeros_us(unsigned short x)
    { return x ? (unsigned)__builtin_ctz((unsigned)x) : (unsigned)(CHAR_BIT*sizeof(unsigned short)); }
static __inline__ unsigned int stdc_trailing_zeros_ui(unsigned int x)
    { return x ? (unsigned)__builtin_ctz(x) : (unsigned)(CHAR_BIT*sizeof(unsigned int)); }
static __inline__ unsigned int stdc_trailing_zeros_ul(unsigned long x)
    { return x ? (unsigned)__builtin_ctzl(x) : (unsigned)(CHAR_BIT*sizeof(unsigned long)); }
static __inline__ unsigned int stdc_trailing_zeros_ull(unsigned long long x)
    { return x ? (unsigned)__builtin_ctzll(x) : (unsigned)(CHAR_BIT*sizeof(unsigned long long)); }

/* ── stdc_trailing_ones ── */
static __inline__ unsigned int stdc_trailing_ones_uc(unsigned char x)
    { return stdc_trailing_zeros_uc((unsigned char)~x); }
static __inline__ unsigned int stdc_trailing_ones_us(unsigned short x)
    { return stdc_trailing_zeros_us((unsigned short)~x); }
static __inline__ unsigned int stdc_trailing_ones_ui(unsigned int x)
    { return stdc_trailing_zeros_ui(~x); }
static __inline__ unsigned int stdc_trailing_ones_ul(unsigned long x)
    { return stdc_trailing_zeros_ul(~x); }
static __inline__ unsigned int stdc_trailing_ones_ull(unsigned long long x)
    { return stdc_trailing_zeros_ull(~x); }

/* ── stdc_first_leading_zero ── */
static __inline__ unsigned int stdc_first_leading_zero_uc(unsigned char x)
    { return stdc_leading_ones_uc(x) + 1u > CHAR_BIT ? 0u : stdc_leading_ones_uc(x) + 1u; }
static __inline__ unsigned int stdc_first_leading_zero_us(unsigned short x)
    { unsigned w=(unsigned)(CHAR_BIT*sizeof(unsigned short)); unsigned n=stdc_leading_ones_us(x); return n==w?0u:n+1u; }
static __inline__ unsigned int stdc_first_leading_zero_ui(unsigned int x)
    { unsigned w=(unsigned)(CHAR_BIT*sizeof(unsigned int)); unsigned n=stdc_leading_ones_ui(x); return n==w?0u:n+1u; }
static __inline__ unsigned int stdc_first_leading_zero_ul(unsigned long x)
    { unsigned w=(unsigned)(CHAR_BIT*sizeof(unsigned long)); unsigned n=stdc_leading_ones_ul(x); return n==w?0u:n+1u; }
static __inline__ unsigned int stdc_first_leading_zero_ull(unsigned long long x)
    { unsigned w=(unsigned)(CHAR_BIT*sizeof(unsigned long long)); unsigned n=stdc_leading_ones_ull(x); return n==w?0u:n+1u; }

/* ── stdc_first_leading_one ── */
static __inline__ unsigned int stdc_first_leading_one_uc(unsigned char x)
    { return x ? stdc_leading_zeros_uc(x) + 1u : 0u; }
static __inline__ unsigned int stdc_first_leading_one_us(unsigned short x)
    { return x ? stdc_leading_zeros_us(x) + 1u : 0u; }
static __inline__ unsigned int stdc_first_leading_one_ui(unsigned int x)
    { return x ? stdc_leading_zeros_ui(x) + 1u : 0u; }
static __inline__ unsigned int stdc_first_leading_one_ul(unsigned long x)
    { return x ? stdc_leading_zeros_ul(x) + 1u : 0u; }
static __inline__ unsigned int stdc_first_leading_one_ull(unsigned long long x)
    { return x ? stdc_leading_zeros_ull(x) + 1u : 0u; }

/* ── stdc_first_trailing_zero ── */
static __inline__ unsigned int stdc_first_trailing_zero_uc(unsigned char x)
    { unsigned n=stdc_trailing_ones_uc(x); return n==CHAR_BIT?0u:n+1u; }
static __inline__ unsigned int stdc_first_trailing_zero_us(unsigned short x)
    { unsigned w=(unsigned)(CHAR_BIT*sizeof(unsigned short)); unsigned n=stdc_trailing_ones_us(x); return n==w?0u:n+1u; }
static __inline__ unsigned int stdc_first_trailing_zero_ui(unsigned int x)
    { unsigned w=(unsigned)(CHAR_BIT*sizeof(unsigned int)); unsigned n=stdc_trailing_ones_ui(x); return n==w?0u:n+1u; }
static __inline__ unsigned int stdc_first_trailing_zero_ul(unsigned long x)
    { unsigned w=(unsigned)(CHAR_BIT*sizeof(unsigned long)); unsigned n=stdc_trailing_ones_ul(x); return n==w?0u:n+1u; }
static __inline__ unsigned int stdc_first_trailing_zero_ull(unsigned long long x)
    { unsigned w=(unsigned)(CHAR_BIT*sizeof(unsigned long long)); unsigned n=stdc_trailing_ones_ull(x); return n==w?0u:n+1u; }

/* ── stdc_first_trailing_one ── */
static __inline__ unsigned int stdc_first_trailing_one_uc(unsigned char x)
    { return x ? stdc_trailing_zeros_uc(x) + 1u : 0u; }
static __inline__ unsigned int stdc_first_trailing_one_us(unsigned short x)
    { return x ? stdc_trailing_zeros_us(x) + 1u : 0u; }
static __inline__ unsigned int stdc_first_trailing_one_ui(unsigned int x)
    { return x ? stdc_trailing_zeros_ui(x) + 1u : 0u; }
static __inline__ unsigned int stdc_first_trailing_one_ul(unsigned long x)
    { return x ? stdc_trailing_zeros_ul(x) + 1u : 0u; }
static __inline__ unsigned int stdc_first_trailing_one_ull(unsigned long long x)
    { return x ? stdc_trailing_zeros_ull(x) + 1u : 0u; }

/* ── stdc_count_zeros ── */
static __inline__ unsigned int stdc_count_zeros_uc(unsigned char x)
    { return (unsigned)__builtin_popcount((unsigned char)~x); }
static __inline__ unsigned int stdc_count_zeros_us(unsigned short x)
    { return (unsigned)__builtin_popcount((unsigned short)~x); }
static __inline__ unsigned int stdc_count_zeros_ui(unsigned int x)
    { return (unsigned)__builtin_popcount(~x); }
static __inline__ unsigned int stdc_count_zeros_ul(unsigned long x)
    { return (unsigned)__builtin_popcountl(~x); }
static __inline__ unsigned int stdc_count_zeros_ull(unsigned long long x)
    { return (unsigned)__builtin_popcountll(~x); }

/* ── stdc_count_ones ── */
static __inline__ unsigned int stdc_count_ones_uc(unsigned char x)
    { return (unsigned)__builtin_popcount((unsigned)x); }
static __inline__ unsigned int stdc_count_ones_us(unsigned short x)
    { return (unsigned)__builtin_popcount((unsigned)x); }
static __inline__ unsigned int stdc_count_ones_ui(unsigned int x)
    { return (unsigned)__builtin_popcount(x); }
static __inline__ unsigned int stdc_count_ones_ul(unsigned long x)
    { return (unsigned)__builtin_popcountl(x); }
static __inline__ unsigned int stdc_count_ones_ull(unsigned long long x)
    { return (unsigned)__builtin_popcountll(x); }

/* ── stdc_has_single_bit ── */
static __inline__ _Bool stdc_has_single_bit_uc(unsigned char x)
    { return x != 0 && (x & (unsigned char)(x-1u)) == 0; }
static __inline__ _Bool stdc_has_single_bit_us(unsigned short x)
    { return x != 0 && (x & (unsigned short)(x-1u)) == 0; }
static __inline__ _Bool stdc_has_single_bit_ui(unsigned int x)
    { return x != 0 && (x & (x-1u)) == 0; }
static __inline__ _Bool stdc_has_single_bit_ul(unsigned long x)
    { return x != 0 && (x & (x-1ul)) == 0; }
static __inline__ _Bool stdc_has_single_bit_ull(unsigned long long x)
    { return x != 0 && (x & (x-1ull)) == 0; }

/* ── stdc_bit_width ── */
static __inline__ unsigned int stdc_bit_width_uc(unsigned char x)
    { return x ? CHAR_BIT - stdc_leading_zeros_uc(x) : 0u; }
static __inline__ unsigned int stdc_bit_width_us(unsigned short x)
    { return x ? (unsigned)(CHAR_BIT*sizeof(unsigned short)) - stdc_leading_zeros_us(x) : 0u; }
static __inline__ unsigned int stdc_bit_width_ui(unsigned int x)
    { return x ? (unsigned)(CHAR_BIT*sizeof(unsigned int)) - stdc_leading_zeros_ui(x) : 0u; }
static __inline__ unsigned int stdc_bit_width_ul(unsigned long x)
    { return x ? (unsigned)(CHAR_BIT*sizeof(unsigned long)) - stdc_leading_zeros_ul(x) : 0u; }
static __inline__ unsigned int stdc_bit_width_ull(unsigned long long x)
    { return x ? (unsigned)(CHAR_BIT*sizeof(unsigned long long)) - stdc_leading_zeros_ull(x) : 0u; }

/* ── stdc_bit_floor ── */
static __inline__ unsigned char stdc_bit_floor_uc(unsigned char x)
    { return x ? (unsigned char)(1u << (stdc_bit_width_uc(x)-1u)) : 0; }
static __inline__ unsigned short stdc_bit_floor_us(unsigned short x)
    { return x ? (unsigned short)(1u << (stdc_bit_width_us(x)-1u)) : 0; }
static __inline__ unsigned int stdc_bit_floor_ui(unsigned int x)
    { return x ? 1u << (stdc_bit_width_ui(x)-1u) : 0u; }
static __inline__ unsigned long stdc_bit_floor_ul(unsigned long x)
    { return x ? 1ul << (stdc_bit_width_ul(x)-1u) : 0ul; }
static __inline__ unsigned long long stdc_bit_floor_ull(unsigned long long x)
    { return x ? 1ull << (stdc_bit_width_ull(x)-1u) : 0ull; }

/* ── stdc_bit_ceil ── */
/* C23 §7.18.4.4: returns 0 when the smallest power of 2 >= x would overflow. */
static __inline__ unsigned char stdc_bit_ceil_uc(unsigned char x) {
    if (x <= 1u) return (unsigned char)1;
    unsigned int w = stdc_bit_width_uc((unsigned char)(x - 1u));
    if (w >= CHAR_BIT * sizeof(unsigned char)) return (unsigned char)0;
    return (unsigned char)(1u << w);
}
static __inline__ unsigned short stdc_bit_ceil_us(unsigned short x) {
    if (x <= 1u) return (unsigned short)1;
    unsigned int w = stdc_bit_width_us((unsigned short)(x - 1u));
    if (w >= CHAR_BIT * sizeof(unsigned short)) return (unsigned short)0;
    return (unsigned short)(1u << w);
}
static __inline__ unsigned int stdc_bit_ceil_ui(unsigned int x) {
    if (x <= 1u) return 1u;
    unsigned int w = stdc_bit_width_ui(x - 1u);
    if (w >= CHAR_BIT * sizeof(unsigned int)) return 0u;
    return 1u << w;
}
static __inline__ unsigned long stdc_bit_ceil_ul(unsigned long x) {
    if (x <= 1ul) return 1ul;
    unsigned int w = stdc_bit_width_ul(x - 1ul);
    if (w >= CHAR_BIT * sizeof(unsigned long)) return 0ul;
    return 1ul << w;
}
static __inline__ unsigned long long stdc_bit_ceil_ull(unsigned long long x) {
    if (x <= 1ull) return 1ull;
    unsigned int w = stdc_bit_width_ull(x - 1ull);
    if (w >= CHAR_BIT * sizeof(unsigned long long)) return 0ull;
    return 1ull << w;
}

/* ── stdc_rotate_left / stdc_rotate_right ──
 * The count is reduced modulo the type width. A zero effective count
 * returns the value unchanged, so no shift ever equals the full width. */
static __inline__ unsigned char stdc_rotate_left_uc(unsigned char x, unsigned int c) {
    unsigned int w = CHAR_BIT, k = c % w;
    return (unsigned char)(k ? ((x << k) | (x >> (w - k))) : x);
}
static __inline__ unsigned short stdc_rotate_left_us(unsigned short x, unsigned int c) {
    unsigned int w = CHAR_BIT * sizeof(unsigned short), k = c % w;
    return (unsigned short)(k ? ((x << k) | (x >> (w - k))) : x);
}
static __inline__ unsigned int stdc_rotate_left_ui(unsigned int x, unsigned int c) {
    unsigned int w = CHAR_BIT * sizeof(unsigned int), k = c % w;
    return k ? ((x << k) | (x >> (w - k))) : x;
}
static __inline__ unsigned long stdc_rotate_left_ul(unsigned long x, unsigned int c) {
    unsigned int w = CHAR_BIT * sizeof(unsigned long), k = c % w;
    return k ? ((x << k) | (x >> (w - k))) : x;
}
static __inline__ unsigned long long stdc_rotate_left_ull(unsigned long long x, unsigned int c) {
    unsigned int w = CHAR_BIT * sizeof(unsigned long long), k = c % w;
    return k ? ((x << k) | (x >> (w - k))) : x;
}

static __inline__ unsigned char stdc_rotate_right_uc(unsigned char x, unsigned int c) {
    unsigned int w = CHAR_BIT, k = c % w;
    return (unsigned char)(k ? ((x >> k) | (x << (w - k))) : x);
}
static __inline__ unsigned short stdc_rotate_right_us(unsigned short x, unsigned int c) {
    unsigned int w = CHAR_BIT * sizeof(unsigned short), k = c % w;
    return (unsigned short)(k ? ((x >> k) | (x << (w - k))) : x);
}
static __inline__ unsigned int stdc_rotate_right_ui(unsigned int x, unsigned int c) {
    unsigned int w = CHAR_BIT * sizeof(unsigned int), k = c % w;
    return k ? ((x >> k) | (x << (w - k))) : x;
}
static __inline__ unsigned long stdc_rotate_right_ul(unsigned long x, unsigned int c) {
    unsigned int w = CHAR_BIT * sizeof(unsigned long), k = c % w;
    return k ? ((x >> k) | (x << (w - k))) : x;
}
static __inline__ unsigned long long stdc_rotate_right_ull(unsigned long long x, unsigned int c) {
    unsigned int w = CHAR_BIT * sizeof(unsigned long long), k = c % w;
    return k ? ((x >> k) | (x << (w - k))) : x;
}

/* ══════════════════════════════════════════════════════════════════
 * C23 _Generic macros (require C11 or later).
 * ══════════════════════════════════════════════════════════════════ */
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
# define stdc_leading_zeros(x) _Generic((x), \
    unsigned char:      stdc_leading_zeros_uc,  \
    unsigned short:     stdc_leading_zeros_us,  \
    unsigned int:       stdc_leading_zeros_ui,  \
    unsigned long:      stdc_leading_zeros_ul,  \
    unsigned long long: stdc_leading_zeros_ull  \
    )(x)
# define stdc_leading_ones(x) _Generic((x), \
    unsigned char:      stdc_leading_ones_uc,  \
    unsigned short:     stdc_leading_ones_us,  \
    unsigned int:       stdc_leading_ones_ui,  \
    unsigned long:      stdc_leading_ones_ul,  \
    unsigned long long: stdc_leading_ones_ull  \
    )(x)
# define stdc_trailing_zeros(x) _Generic((x), \
    unsigned char:      stdc_trailing_zeros_uc,  \
    unsigned short:     stdc_trailing_zeros_us,  \
    unsigned int:       stdc_trailing_zeros_ui,  \
    unsigned long:      stdc_trailing_zeros_ul,  \
    unsigned long long: stdc_trailing_zeros_ull  \
    )(x)
# define stdc_trailing_ones(x) _Generic((x), \
    unsigned char:      stdc_trailing_ones_uc,  \
    unsigned short:     stdc_trailing_ones_us,  \
    unsigned int:       stdc_trailing_ones_ui,  \
    unsigned long:      stdc_trailing_ones_ul,  \
    unsigned long long: stdc_trailing_ones_ull  \
    )(x)
# define stdc_first_leading_zero(x) _Generic((x), \
    unsigned char:      stdc_first_leading_zero_uc,  \
    unsigned short:     stdc_first_leading_zero_us,  \
    unsigned int:       stdc_first_leading_zero_ui,  \
    unsigned long:      stdc_first_leading_zero_ul,  \
    unsigned long long: stdc_first_leading_zero_ull  \
    )(x)
# define stdc_first_leading_one(x) _Generic((x), \
    unsigned char:      stdc_first_leading_one_uc,  \
    unsigned short:     stdc_first_leading_one_us,  \
    unsigned int:       stdc_first_leading_one_ui,  \
    unsigned long:      stdc_first_leading_one_ul,  \
    unsigned long long: stdc_first_leading_one_ull  \
    )(x)
# define stdc_first_trailing_zero(x) _Generic((x), \
    unsigned char:      stdc_first_trailing_zero_uc,  \
    unsigned short:     stdc_first_trailing_zero_us,  \
    unsigned int:       stdc_first_trailing_zero_ui,  \
    unsigned long:      stdc_first_trailing_zero_ul,  \
    unsigned long long: stdc_first_trailing_zero_ull  \
    )(x)
# define stdc_first_trailing_one(x) _Generic((x), \
    unsigned char:      stdc_first_trailing_one_uc,  \
    unsigned short:     stdc_first_trailing_one_us,  \
    unsigned int:       stdc_first_trailing_one_ui,  \
    unsigned long:      stdc_first_trailing_one_ul,  \
    unsigned long long: stdc_first_trailing_one_ull  \
    )(x)
# define stdc_count_zeros(x) _Generic((x), \
    unsigned char:      stdc_count_zeros_uc,  \
    unsigned short:     stdc_count_zeros_us,  \
    unsigned int:       stdc_count_zeros_ui,  \
    unsigned long:      stdc_count_zeros_ul,  \
    unsigned long long: stdc_count_zeros_ull  \
    )(x)
# define stdc_count_ones(x) _Generic((x), \
    unsigned char:      stdc_count_ones_uc,  \
    unsigned short:     stdc_count_ones_us,  \
    unsigned int:       stdc_count_ones_ui,  \
    unsigned long:      stdc_count_ones_ul,  \
    unsigned long long: stdc_count_ones_ull  \
    )(x)
# define stdc_has_single_bit(x) _Generic((x), \
    unsigned char:      stdc_has_single_bit_uc,  \
    unsigned short:     stdc_has_single_bit_us,  \
    unsigned int:       stdc_has_single_bit_ui,  \
    unsigned long:      stdc_has_single_bit_ul,  \
    unsigned long long: stdc_has_single_bit_ull  \
    )(x)
# define stdc_bit_width(x) _Generic((x), \
    unsigned char:      stdc_bit_width_uc,  \
    unsigned short:     stdc_bit_width_us,  \
    unsigned int:       stdc_bit_width_ui,  \
    unsigned long:      stdc_bit_width_ul,  \
    unsigned long long: stdc_bit_width_ull  \
    )(x)
# define stdc_bit_floor(x) _Generic((x), \
    unsigned char:      stdc_bit_floor_uc,  \
    unsigned short:     stdc_bit_floor_us,  \
    unsigned int:       stdc_bit_floor_ui,  \
    unsigned long:      stdc_bit_floor_ul,  \
    unsigned long long: stdc_bit_floor_ull  \
    )(x)
# define stdc_bit_ceil(x) _Generic((x), \
    unsigned char:      stdc_bit_ceil_uc,  \
    unsigned short:     stdc_bit_ceil_us,  \
    unsigned int:       stdc_bit_ceil_ui,  \
    unsigned long:      stdc_bit_ceil_ul,  \
    unsigned long long: stdc_bit_ceil_ull  \
    )(x)
# define stdc_rotate_left(x, c) _Generic((x), \
    unsigned char:      stdc_rotate_left_uc,  \
    unsigned short:     stdc_rotate_left_us,  \
    unsigned int:       stdc_rotate_left_ui,  \
    unsigned long:      stdc_rotate_left_ul,  \
    unsigned long long: stdc_rotate_left_ull  \
    )((x), (c))
# define stdc_rotate_right(x, c) _Generic((x), \
    unsigned char:      stdc_rotate_right_uc,  \
    unsigned short:     stdc_rotate_right_us,  \
    unsigned int:       stdc_rotate_right_ui,  \
    unsigned long:      stdc_rotate_right_ul,  \
    unsigned long long: stdc_rotate_right_ull  \
    )((x), (c))
#endif /* C11+ */

#ifdef __cplusplus
}
#endif

#endif /* _STDBIT_H */
