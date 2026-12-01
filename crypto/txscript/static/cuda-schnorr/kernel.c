/* Each thread checks sG - H_tag(r || pk || msg)P for one signature using
 * the field, scalar and group implementation from the pinned libsecp256k1.
 * The host supplies the tagged challenge alongside the original signature and x-only key. */
#define USE_FORCE_WIDEMUL_INT64
#define USE_EXTERNAL_DEFAULT_CALLBACKS
#define ECMULT_WINDOW_SIZE 8
#include "field_impl.h"
#include "scalar_impl.h"
#include "group_impl.h"
#include "ecmult_impl.h"
#include "precomputed_ecmult.c"
#define secp(name) rustsecp256k1_v0_10_0_ ## name
static int check(const unsigned char *input) {
    secp(fe) x, rx;
    secp(ge) pk, r;
    secp(gej) pj, rj;
    secp(scalar) e, s;
    int overflow;
    if (!secp(fe_set_b32_limit)(&rx, input) || !secp(fe_set_b32_limit)(&x, input + 64) || !secp(ge_set_xo_var)(&pk, &x, 0)) return 0;
    secp(scalar_set_b32)(&s, input + 32, &overflow);
    if (overflow) return 0;
    secp(scalar_set_b32)(&e, input + 96, 0);
    secp(scalar_negate)(&e, &e);
    secp(gej_set_ge)(&pj, &pk);
    secp(ecmult)(&rj, &pj, &e, &s);
    secp(ge_set_gej_var)(&r, &rj);
    if (secp(ge_is_infinity)(&r)) return 0;
    secp(fe_normalize_var)(&r.y);
    return !secp(fe_is_odd)(&r.y) && secp(fe_equal)(&rx, &r.x);
}
void verify(const unsigned char *data, unsigned char *results, unsigned int count) {
    unsigned int t,b,n;
    __asm__("mov.u32 %0, %%tid.x;" : "=r"(t));
    __asm__("mov.u32 %0, %%ctaid.x;" : "=r"(b));
    __asm__("mov.u32 %0, %%ntid.x;" : "=r"(n));
    unsigned i=t+b*n;
    if (i<count) results[i]=check(data+128*i);
}
