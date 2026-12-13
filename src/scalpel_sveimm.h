/* SVE logical-immediate decode (oracle-harvested):
   N = bit17, immr = bits16-11, imms = bits10-5; bits19-18 must be 0.
   value = ROR(pattern[N][imms], immr) within esize[N][imms] (0 = invalid).
   DUPM2 bit immr set -> dupm alias (opc=3) instead of mov. */
static const unsigned char ARM_SVEIMM_ESIZE2[2][64] = {
    {
        32,32,32,32,32,32,32,32,
        32,32,32,32,32,32,32,32,
        32,32,32,32,32,32,32,32,
        32,32,32,32,32,32,32,0,
        16,16,16,16,16,16,16,16,
        16,16,16,16,16,16,16,0,
        8,8,8,8,8,8,8,0,
        8,8,8,0,8,0,0,0,
    },
    {
        64,64,64,64,64,64,64,64,
        64,64,64,64,64,64,64,64,
        64,64,64,64,64,64,64,64,
        64,64,64,64,64,64,64,64,
        64,64,64,64,64,64,64,64,
        64,64,64,64,64,64,64,64,
        64,64,64,64,64,64,64,64,
        64,64,64,64,64,64,64,0,
    },
};
static const unsigned long long ARM_SVEIMM_PAT[2][64] = {
    {
        0x1ULL,0x3ULL,0x7ULL,0xfULL,0x1fULL,0x3fULL,0x7fULL,0xffULL,
        0x1ffULL,0x3ffULL,0x7ffULL,0xfffULL,0x1fffULL,0x3fffULL,0x7fffULL,0xffffULL,
        0x1ffffULL,0x3ffffULL,0x7ffffULL,0xfffffULL,0x1fffffULL,0x3fffffULL,0x7fffffULL,0xffffffULL,
        0x1ffffffULL,0x3ffffffULL,0x7ffffffULL,0xfffffffULL,0x1fffffffULL,0x3fffffffULL,0x7fffffffULL,0,
        0x1ULL,0x3ULL,0x7ULL,0xfULL,0x1fULL,0x3fULL,0x7fULL,0xffULL,
        0x1ffULL,0x3ffULL,0x7ffULL,0xfffULL,0x1fffULL,0x3fffULL,0x7fffULL,0,
        0x1ULL,0x3ULL,0x7ULL,0xfULL,0x1fULL,0x3fULL,0x7fULL,0,
        0x11ULL,0x33ULL,0x77ULL,0,0x55ULL,0,0,0,
    },
    {
        0x1ULL,0x3ULL,0x7ULL,0xfULL,0x1fULL,0x3fULL,0x7fULL,0xffULL,
        0x1ffULL,0x3ffULL,0x7ffULL,0xfffULL,0x1fffULL,0x3fffULL,0x7fffULL,0xffffULL,
        0x1ffffULL,0x3ffffULL,0x7ffffULL,0xfffffULL,0x1fffffULL,0x3fffffULL,0x7fffffULL,0xffffffULL,
        0x1ffffffULL,0x3ffffffULL,0x7ffffffULL,0xfffffffULL,0x1fffffffULL,0x3fffffffULL,0x7fffffffULL,0xffffffffULL,
        0x1ffffffffULL,0x3ffffffffULL,0x7ffffffffULL,0xfffffffffULL,0x1fffffffffULL,0x3fffffffffULL,0x7fffffffffULL,0xffffffffffULL,
        0x1ffffffffffULL,0x3ffffffffffULL,0x7ffffffffffULL,0xfffffffffffULL,0x1fffffffffffULL,0x3fffffffffffULL,0x7fffffffffffULL,0xffffffffffffULL,
        0x1ffffffffffffULL,0x3ffffffffffffULL,0x7ffffffffffffULL,0xfffffffffffffULL,0x1fffffffffffffULL,0x3fffffffffffffULL,0x7fffffffffffffULL,0xffffffffffffffULL,
        0x1ffffffffffffffULL,0x3ffffffffffffffULL,0x7ffffffffffffffULL,0xfffffffffffffffULL,0x1fffffffffffffffULL,0x3fffffffffffffffULL,0x7fffffffffffffffULL,0,
    },
};
static const unsigned long long ARM_SVEIMM_DUPM2[2][64] = {
    {
        0xfdfc0001fdfc0001ULL,0xf9f80001f9f80001ULL,0xf1f00001f1f00001ULL,0xe1e00001e1e00001ULL,0xc1c00001c1c00001ULL,0x8180000181800001ULL,0x100000101000001ULL,0,
        0,0,0,0,0,0,0,0,
        0x2000000020000ULL,0x4000000040000ULL,0x8000000080000ULL,0x10000000100000ULL,0x20000000200000ULL,0x40000000400000ULL,0x80000000800000ULL,0x100000001000000ULL,
        0x200000002000000ULL,0x600000006000000ULL,0xe0000000e000000ULL,0x1e0000001e000000ULL,0x3e0000003e000000ULL,0x7e0000007e000000ULL,0xfe000000fe000000ULL,0,
        0xfdfffdfffdfffdffULL,0xf9fdf9fdf9fdf9fdULL,0xf1f9f1f9f1f9f1f9ULL,0xe1f1e1f1e1f1e1f1ULL,0xc1e1c1e1c1e1c1e1ULL,0x81c181c181c181c1ULL,0x181018101810181ULL,0x100010001000100ULL,
        0x200020002000200ULL,0x600060006000600ULL,0xe000e000e000e00ULL,0x1e001e001e001e00ULL,0x3e003e003e003e00ULL,0x7e007e007e007e00ULL,0xfe00fe00fe00fe00ULL,0,
        0xffffffffffffffffULL,0xffffffffffffffffULL,0xffffffffffffffffULL,0xffffffffffffffffULL,0xffffffffffffffffULL,0xffffffffffffffffULL,0xffffffffffffffffULL,0,
        0xffffffffffffffffULL,0xffffffffffffffffULL,0xffffffffffffffffULL,0,0xffffffffffffffffULL,0,0,0,
    },
    {
        0xfdfc000000000001ULL,0xf9f8000000000001ULL,0xf1f0000000000001ULL,0xe1e0000000000001ULL,0xc1c0000000000001ULL,0x8180000000000001ULL,0x100000000000001ULL,0,
        0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,
        0x2000000000000ULL,0x4000000000000ULL,0x8000000000000ULL,0x10000000000000ULL,0x20000000000000ULL,0x40000000000000ULL,0x80000000000000ULL,0x100000000000000ULL,
        0x200000000000000ULL,0x600000000000000ULL,0xe00000000000000ULL,0x1e00000000000000ULL,0x3e00000000000000ULL,0x7e00000000000000ULL,0xfe00000000000000ULL,0,
    },
};
