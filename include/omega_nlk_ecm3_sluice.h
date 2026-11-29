#ifndef OMEGA_NLK_ECM3_SLUICE_H
#define OMEGA_NLK_ECM3_SLUICE_H

#include "omega_gate.h"
#include "sha256_zero_dep.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* ============================================================================
 * OmegaGate-QNX :: L0 NLK + Genuine 3-Curve Weierstrass Lenstra-ECM ([2520]P_0)
 *                  + Phase Mirror v0.3 + Q_LP Paradox + RM(1,3) HPIS Sluice
 *
 * Strictly integer-only ISO C11 (0 IEEE-754 FP types or instructions, 0 malloc).
 * Cross-linked sibling chamber: https://github.com/sololys/FASE_SPEIL_v0_1
 *
 *   1. L0 NLK (Non-Linear Keyed Involution):
 *      32-bit 3-round PRESENT S-box 16+16 Feistel involution T_q(T_q(s)) == s.
 *      Enforces:
 *        - Guard byte s_anchor[7:0] == 0xA5 (breach -> sticky KILL 0x00)
 *        - MASK_FROZEN q_key_pass1 == q_key_pass2 (breach -> sticky KILL 0x00)
 *        - Exact pre-image T_q(y_cand) == s_anchor (mismatch -> TRAP 0x5A)
 *   2. Genuine 3-Curve Weierstrass Elliptic-Curve Guard in HOLD:
 *      Evaluates [2520]P_0 (k = lcm(1..10)) across three distinct curves
 *      y^2 = x^3 + a_i*x + b_i (mod N) for a_i in {1, 3, 7} using 44-bit
 *      shift-add modular multiplication and Stein-Kaliski binary extended GCD
 *      (0 '/', 0 '%', 0 '*', 0 IEEE-754 FP).
 *   3. Non-Tautological 64-Bit PRESENT-SPN Feistel Bus Mirror + SHA-256 WAL.
 * ============================================================================ */

#define OMEGA_DEV_NLK_ECM3_GATE               "/dev/nlk_ecm3_gate"
#define OMEGA_PRIO_NLK_ECM3_GATE              25

/* Pipeline stages */
#define OMEGA_ECM3_STAGE_RAW                  ((uint8_t)0u)
#define OMEGA_ECM3_STAGE_ESTIMATE             ((uint8_t)1u)
#define OMEGA_ECM3_STAGE_STRUCT               ((uint8_t)2u)
#define OMEGA_ECM3_STAGE_VIABILITY            ((uint8_t)3u)
#define OMEGA_ECM3_STAGE_COMMITTED            ((uint8_t)4u)

/* RM(1,3) distance-4 gate verdicts */
#define OMEGA_ECM3_VERDICT_KILL               ((uint8_t)0x00u)
#define OMEGA_ECM3_VERDICT_HOLD               ((uint8_t)0x3Cu)
#define OMEGA_ECM3_VERDICT_TRAP               ((uint8_t)0x5Au)
#define OMEGA_ECM3_VERDICT_OPEN               ((uint8_t)0xA5u)

/* L0 NLK sparse guard byte */
#define OMEGA_ECM3_NLK_GUARD_BYTE             ((uint8_t)0xA5u)

/* RM(1,3) distance-4 HPIS resolved outcomes */
#define OMEGA_ECM3_RES_KILLED                 ((uint8_t)0x00u)
#define OMEGA_ECM3_RES_HELD_FOR_READMISSION   ((uint8_t)0x3Cu)
#define OMEGA_ECM3_RES_SHADOW_ROUTED          ((uint8_t)0x5Au)
#define OMEGA_ECM3_RES_SABOTAGE_BYPASS        ((uint8_t)0x66u)
#define OMEGA_ECM3_RES_HW_INCONSISTENCY       ((uint8_t)0x99u)
#define OMEGA_ECM3_RES_REALIZED               ((uint8_t)0xA5u)

/* Paradox codes */
#define OMEGA_ECM3_PCODE_NONE                 ((uint8_t)0u)
#define OMEGA_ECM3_PCODE_ORDER_RESIDUAL       ((uint8_t)1u)
#define OMEGA_ECM3_PCODE_COMMITTED_NO_HW      ((uint8_t)2u)
#define OMEGA_ECM3_PCODE_UNSIGNED_HW          ((uint8_t)3u)

/* Hardware port 0xE9 output bitmask (0 shoot-through: bit 0 & bit 1 never both 1) */
#define OMEGA_ECM3_HW_HOLD_0V                 ((uint8_t)0x00u)
#define OMEGA_ECM3_HW_OPEN_5V                 ((uint8_t)0x01u)
#define OMEGA_ECM3_HW_KILL_CROWBAR            ((uint8_t)0x02u)
#define OMEGA_ECM3_HW_TRAP_SHUNT              ((uint8_t)0x04u)

/* Thresholds & constants */
#define OMEGA_ECM3_PPM_MAX                    UINT32_C(1000000)
#define OMEGA_ECM3_SPEC_OPEN_MAX_PPM          UINT32_C(950000)
#define OMEGA_ECM3_SPEC_HOLD_MAX_PPM          UINT32_C(1000000)
#define OMEGA_ECM3_RESID_OPEN_MAX_PPM         UINT32_C(50000)
#define OMEGA_ECM3_RISK_OPEN_MAX_PPM          UINT32_C(250000)
#define OMEGA_ECM3_RISK_HOLD_MAX_PPM          UINT32_C(700000)

#define OMEGA_ECM3_MOD44_MAX                  UINT64_C(0x00000FFFFFFFFFFF)
#define OMEGA_ECM3_DEFAULT_MOD_N              (UINT64_C(1000003) * UINT64_C(1000033))
#define OMEGA_ECM3_K_LCM10                    ((uint16_t)2520u)

#define OMEGA_ECM3_MIRROR_SALT0               UINT32_C(0xA55AC33C)
#define OMEGA_ECM3_MIRROR_SALT1               UINT32_C(0x5A5AC33C)
#define OMEGA_ECM3_RESET_SALT                 UINT32_C(0x99663CC3)
#define OMEGA_ECM3_PRESENT_SBOX64             UINT64_C(0x21748FE3DA09B65C)

typedef struct {
    bool     inf;
    uint64_t x;
    uint64_t y;
} omega_ecm3_point_t;

typedef struct {
    bool     open_allowed;
    uint8_t  curve_id;
    uint64_t revealed_factor;
} omega_ecm3_guard_t;

typedef struct {
    uint32_t last_tick;
    bool     kill_latched;
    bool     trap_latched;
    uint32_t wal_head;
    uint32_t wal_count;
    uint32_t trap_pulse_count;
    uint8_t  sha256_head[32];
} omega_ecm3_ctx_t;

typedef struct {
    uint32_t tick;
    uint8_t  stage;
    uint32_t s_anchor;
    uint32_t y_cand;
    uint32_t q_key_pass1;
    uint32_t q_key_pass2;
    uint32_t residual_ppm;
    uint32_t spectral_radius_ppm;
    uint32_t order_residual_ppm;
    uint32_t risk_ppm;
    uint32_t mirror_key;
    uint32_t mirror_rx_l;
    uint32_t mirror_rx_r;
    uint64_t ec_q;
    uint64_t ec_p;
    uint64_t modulus_n;
    uint32_t w_ext_id;
    uint8_t  hpis_enable;
    bool     signature_valid;
    bool     order_valid;
    uint16_t exfiltration_hits;
    uint32_t l01_key;
    uint32_t l01_auth_l;
    uint32_t l01_auth_r;
    bool     l01_kill_reset;
    bool     l01_trap_clear;
    bool     async_kill_n;
} omega_ecm3_in_t;

typedef struct {
    uint8_t  verdict;
    uint8_t  res_code;
    uint8_t  paradox_code;
    uint8_t  curve_id;
    uint64_t revealed_factor;
    bool     nlk_ok;
    bool     mirror_ok;
    bool     driver_enable;
    bool     kill_latched;
    bool     trap_latched;
    bool     wal_appended;
    uint8_t  hw_port_byte;
    uint32_t wal_head;
    uint32_t wal_count;
    uint8_t  sha256_head[32];
} omega_ecm3_out_t;

typedef struct {
    uint32_t wal_head;
    uint32_t wal_count;
    uint32_t trap_pulse_count;
    uint8_t  kill_latched;
    uint8_t  trap_latched;
    uint8_t  sha256_head[32];
} omega_ecm3_status_t;

typedef union {
    omega_ecm3_in_t  req;
    omega_ecm3_out_t rep;
} omega_ecm3_io_t;

#ifdef __QNX__
#include <devctl.h>
#define OMEGA_DCMD_NLK_ECM3_EVAL       __DIOTF(_DCMD_MISC, 0x71, omega_ecm3_io_t)
#define OMEGA_DCMD_NLK_ECM3_ASYNC_KILL __DIOF(_DCMD_MISC,  0x72, omega_ecm3_status_t)
#define OMEGA_DCMD_NLK_ECM3_STATUS     __DIOF(_DCMD_MISC,  0x73, omega_ecm3_status_t)
#endif

static inline uint8_t omega_ecm3_sbox4(uint8_t nib) {
    uint8_t sh = (uint8_t)((nib & 0x0Fu) << 2u);
    return (uint8_t)((OMEGA_ECM3_PRESENT_SBOX64 >> sh) & UINT64_C(0x0F));
}

static inline uint16_t omega_ecm3_sbox16(uint16_t v) {
    uint16_t b3 = (uint16_t)omega_ecm3_sbox4((uint8_t)(v >> 12u)) << 12u;
    uint16_t b2 = (uint16_t)omega_ecm3_sbox4((uint8_t)(v >> 8u))  << 8u;
    uint16_t b1 = (uint16_t)omega_ecm3_sbox4((uint8_t)(v >> 4u))  << 4u;
    uint16_t b0 = (uint16_t)omega_ecm3_sbox4((uint8_t)v);
    return (uint16_t)(b3 | b2 | b1 | b0);
}

static inline uint16_t omega_ecm3_rotl16(uint16_t v, uint8_t s) {
    uint8_t k = (uint8_t)(s & 15u);
    return (k == 0u) ? v : (uint16_t)((uint16_t)(v << k) | (uint16_t)(v >> (16u - k)));
}

static inline uint32_t omega_ecm3_rotl32(uint32_t v, uint8_t s) {
    uint8_t k = (uint8_t)(s & 31u);
    return (k == 0u) ? v : ((uint32_t)(v << k) | (uint32_t)(v >> (32u - k)));
}

static inline uint16_t omega_ecm3_nlk_f16(uint16_t half, uint16_t key) {
    uint16_t s = omega_ecm3_sbox16((uint16_t)(half ^ key));
    return (uint16_t)(omega_ecm3_rotl16(s, 3u) ^ omega_ecm3_rotl16(s, 11u));
}

static inline uint32_t omega_ecm3_nlk_involute(uint32_t state, uint32_t q_key) {
    uint16_t l  = (uint16_t)(state >> 16u);
    uint16_t r  = (uint16_t)(state & UINT32_C(0xFFFF));
    uint16_t kl = (uint16_t)(q_key >> 16u);
    uint16_t kr = (uint16_t)(q_key & UINT32_C(0xFFFF));

    l = (uint16_t)(l ^ omega_ecm3_nlk_f16(r, kr));
    r = (uint16_t)(r ^ omega_ecm3_nlk_f16(l, kl));
    l = (uint16_t)(l ^ omega_ecm3_nlk_f16(r, kr));
    return ((uint32_t)l << 16u) | (uint32_t)r;
}

static inline uint32_t omega_ecm3_f32(uint32_t half, uint32_t key) {
    uint32_t x  = half ^ key;
    uint32_t sv = ((uint32_t)omega_ecm3_sbox16((uint16_t)(x >> 16u)) << 16u) |
                  (uint32_t)omega_ecm3_sbox16((uint16_t)(x & UINT32_C(0xFFFF)));
    return omega_ecm3_rotl32(sv, 5u) ^ omega_ecm3_rotl32(sv, 17u);
}

static inline void omega_ecm3_feistel64(
    uint32_t in_l, uint32_t in_r,
    uint32_t k0,   uint32_t k1,
    uint32_t *out_l, uint32_t *out_r
) {
    uint32_t l1 = in_l ^ omega_ecm3_f32(in_r, k0);
    uint32_t r1 = in_r ^ omega_ecm3_f32(l1,   k1);
    uint32_t l2 = l1   ^ omega_ecm3_f32(r1,   k0);
    *out_l = l2;
    *out_r = r1;
}

static inline uint64_t omega_ecm3_mod_add44(uint64_t a, uint64_t b, uint64_t m) {
    uint64_t sum = a + b;
    return (sum >= m) ? (sum - m) : sum;
}

static inline uint64_t omega_ecm3_mod_sub44(uint64_t a, uint64_t b, uint64_t m) {
    return (a >= b) ? (a - b) : (a + m - b);
}

static inline uint64_t omega_ecm3_mod_red45(uint64_t val, uint64_t m) {
    uint64_t rem = UINT64_C(0);
    for (int bit = 44; bit >= 0; --bit) {
        rem = (rem << 1u) | ((val >> (unsigned)bit) & UINT64_C(1));
        if (rem >= m) {
            rem -= m;
        }
    }
    return rem;
}

static inline uint64_t omega_ecm3_mod_mul44(uint64_t a, uint64_t b, uint64_t m) {
    uint64_t acc = UINT64_C(0);
    for (unsigned i = 0u; i < 44u; ++i) {
        if ((b & UINT64_C(1)) != UINT64_C(0)) {
            acc = omega_ecm3_mod_add44(acc, a, m);
        }
        b >>= 1u;
        a = omega_ecm3_mod_add44(a, a, m);
    }
    return acc;
}

static inline uint64_t omega_ecm3_stein_inv_gcd44(uint64_t a, uint64_t m, uint64_t *inv_out) {
    if (a == UINT64_C(0)) {
        *inv_out = UINT64_C(0);
        return m;
    }
    uint64_t u = a, v = m, x1 = UINT64_C(1), x2 = UINT64_C(0);
    while (u != v) {
        if ((u & UINT64_C(1)) == UINT64_C(0)) {
            u >>= 1u;
            x1 = ((x1 & UINT64_C(1)) == UINT64_C(0)) ? (x1 >> 1u) : ((x1 + m) >> 1u);
        } else if ((v & UINT64_C(1)) == UINT64_C(0)) {
            v >>= 1u;
            x2 = ((x2 & UINT64_C(1)) == UINT64_C(0)) ? (x2 >> 1u) : ((x2 + m) >> 1u);
        } else if (u > v) {
            u -= v;
            x1 = omega_ecm3_mod_sub44(x1, x2, m);
        } else {
            v -= u;
            x2 = omega_ecm3_mod_sub44(x2, x1, m);
        }
    }
    *inv_out = (u == UINT64_C(1)) ? x1 : UINT64_C(0);
    return u;
}

static inline uint64_t omega_ecm3_group_op(
    omega_ecm3_point_t p,
    omega_ecm3_point_t q,
    uint64_t a_c,
    uint64_t m,
    omega_ecm3_point_t *out
) {
    if (p.inf) { *out = q; return UINT64_C(1); }
    if (q.inf) { *out = p; return UINT64_C(1); }

    uint64_t num, den;
    if (p.x == q.x) {
        if (omega_ecm3_mod_add44(p.y, q.y, m) == UINT64_C(0)) {
            out->inf = true; out->x = UINT64_C(0); out->y = UINT64_C(0);
            return UINT64_C(1);
        }
        uint64_t x2   = omega_ecm3_mod_mul44(p.x, p.x, m);
        uint64_t x2_2 = omega_ecm3_mod_add44(x2, x2, m);
        uint64_t x2_3 = omega_ecm3_mod_add44(x2_2, x2, m);
        num = omega_ecm3_mod_add44(x2_3, a_c, m);
        den = omega_ecm3_mod_add44(p.y, p.y, m);
    } else {
        num = omega_ecm3_mod_sub44(q.y, p.y, m);
        den = omega_ecm3_mod_sub44(q.x, p.x, m);
    }

    uint64_t inv = UINT64_C(0);
    uint64_t g   = omega_ecm3_stein_inv_gcd44(den, m, &inv);
    if (g > UINT64_C(1) && g < m) {
        return g;
    }
    if (g == m) {
        out->inf = true; out->x = UINT64_C(0); out->y = UINT64_C(0);
        return UINT64_C(1);
    }

    uint64_t s  = omega_ecm3_mod_mul44(num, inv, m);
    uint64_t s2 = omega_ecm3_mod_mul44(s, s, m);
    uint64_t x3 = omega_ecm3_mod_sub44(omega_ecm3_mod_sub44(s2, p.x, m), q.x, m);
    uint64_t y3 = omega_ecm3_mod_sub44(omega_ecm3_mod_mul44(s, omega_ecm3_mod_sub44(p.x, x3, m), m), p.y, m);
    out->inf = false; out->x = x3; out->y = y3;
    return UINT64_C(1);
}

static inline omega_ecm3_guard_t omega_ecm3_eval_curves(uint64_t q_in, uint64_t p_in, uint64_t mod_n) {
    omega_ecm3_guard_t res = { .open_allowed = false, .curve_id = 0u, .revealed_factor = UINT64_C(0) };
    uint64_t q44 = q_in & OMEGA_ECM3_MOD44_MAX;
    uint64_t p44 = p_in & OMEGA_ECM3_MOD44_MAX;
    uint64_t m44 = mod_n & OMEGA_ECM3_MOD44_MAX;

    if (m44 <= UINT64_C(3)) {
        return res;
    }
    if ((m44 & UINT64_C(1)) == UINT64_C(0)) {
        res.curve_id = 1u;
        res.revealed_factor = UINT64_C(2);
        return res;
    }

    uint64_t qm   = omega_ecm3_mod_red45(q44, m44);
    uint64_t pm   = omega_ecm3_mod_red45(p44, m44);
    uint64_t inv0 = UINT64_C(0);
    uint64_t g0   = omega_ecm3_stein_inv_gcd44(omega_ecm3_mod_sub44(pm, qm, m44), m44, &inv0);
    if (g0 > UINT64_C(1) && g0 < m44) {
        res.curve_id = 1u;
        res.revealed_factor = g0;
        return res;
    }

    const uint64_t curves[3] = { UINT64_C(1), UINT64_C(3), UINT64_C(7) };
    for (uint8_t i = 0u; i < 3u; ++i) {
        uint64_t ac = omega_ecm3_mod_red45(curves[i], m44);
        omega_ecm3_point_t cur = {
            .inf = false,
            .x   = omega_ecm3_mod_red45(q44 + (uint64_t)(i + 1u), m44),
            .y   = omega_ecm3_mod_red45(p44 + (uint64_t)(2u * i + 1u), m44)
        };
        omega_ecm3_point_t acc = { .inf = true, .x = UINT64_C(0), .y = UINT64_C(0) };
        uint16_t k = OMEGA_ECM3_K_LCM10;

        for (unsigned b = 0u; b < 12u; ++b) {
            if ((k & 1u) != 0u) {
                uint64_t g = omega_ecm3_group_op(acc, cur, ac, m44, &acc);
                if (g > UINT64_C(1) && g < m44) {
                    res.curve_id = (uint8_t)(i + 1u);
                    res.revealed_factor = g;
                    return res;
                }
            }
            k >>= 1u;
            if (k != 0u) {
                uint64_t g = omega_ecm3_group_op(cur, cur, ac, m44, &cur);
                if (g > UINT64_C(1) && g < m44) {
                    res.curve_id = (uint8_t)(i + 1u);
                    res.revealed_factor = g;
                    return res;
                }
            }
        }
    }

    res.open_allowed    = true;
    res.curve_id        = 0u;
    res.revealed_factor = UINT64_C(1);
    return res;
}

static inline void omega_ecm3_sha256_buf(const uint8_t *data, size_t len, uint8_t out32[32]) {
    sha256_ctx_t sctx;
    sha256_init(&sctx);
    sha256_update(&sctx, data, len);
    sha256_final(&sctx, out32);
}

static inline void omega_ecm3_sha256_advance(
    uint8_t sha_head[32],
    uint32_t wal_head,
    uint32_t tick,
    uint8_t verdict,
    uint8_t res_code
) {
    uint8_t buf[42];
    memcpy(buf, sha_head, 32u);
    buf[32] = (uint8_t)(wal_head & 0xFFu);
    buf[33] = (uint8_t)((wal_head >> 8u) & 0xFFu);
    buf[34] = (uint8_t)((wal_head >> 16u) & 0xFFu);
    buf[35] = (uint8_t)((wal_head >> 24u) & 0xFFu);
    buf[36] = (uint8_t)(tick & 0xFFu);
    buf[37] = (uint8_t)((tick >> 8u) & 0xFFu);
    buf[38] = (uint8_t)((tick >> 16u) & 0xFFu);
    buf[39] = (uint8_t)((tick >> 24u) & 0xFFu);
    buf[40] = verdict;
    buf[41] = res_code;
    omega_ecm3_sha256_buf(buf, sizeof(buf), sha_head);
}

static inline void omega_ecm3_init(omega_ecm3_ctx_t *ctx) {
    static const uint8_t genesis_tag[] = "OMEGA_NLK_ECM3_GENESIS_V03";
    ctx->last_tick        = 0u;
    ctx->kill_latched     = false;
    ctx->trap_latched     = false;
    ctx->wal_head         = UINT32_C(0x811C9DC5);
    ctx->wal_count        = 0u;
    ctx->trap_pulse_count = 0u;
    omega_ecm3_sha256_buf(genesis_tag, sizeof(genesis_tag) - 1u, ctx->sha256_head);
}

static inline uint8_t omega_ecm3_async_kill_assert(omega_ecm3_ctx_t *ctx) {
    ctx->kill_latched = true;
    return OMEGA_ECM3_RES_KILLED;
}

static inline void omega_ecm3_step(
    omega_ecm3_ctx_t *ctx,
    const omega_ecm3_in_t *in,
    omega_ecm3_out_t *out,
    bool *fired_trap_out
) {
    bool nlk_anchor_ok = ((in->s_anchor & UINT32_C(0xFF)) == (uint32_t)OMEGA_ECM3_NLK_GUARD_BYTE);
    bool nlk_mask_ok   = (in->q_key_pass1 == in->q_key_pass2);
    bool nlk_inv_ok    = (omega_ecm3_nlk_involute(in->y_cand, in->q_key_pass1) == in->s_anchor);
    bool nlk_ok        = nlk_anchor_ok && nlk_mask_ok && nlk_inv_ok;

    uint32_t k0 = in->mirror_key ^ ctx->wal_head ^ OMEGA_ECM3_MIRROR_SALT0;
    uint32_t k1 = in->mirror_key ^ OMEGA_ECM3_MIRROR_SALT1;
    uint32_t dec_l = 0u, dec_r = 0u;
    omega_ecm3_feistel64(in->mirror_rx_l, in->mirror_rx_r, k0, k1, &dec_l, &dec_r);
    bool mirror_ok = ((dec_l ^ in->residual_ppm) | (dec_r ^ in->spectral_radius_ppm)) == 0u;

    uint8_t pcode = OMEGA_ECM3_PCODE_NONE;
    if (in->order_valid && (in->order_residual_ppm > 0u)) {
        pcode = OMEGA_ECM3_PCODE_ORDER_RESIDUAL;
    } else if ((in->stage == OMEGA_ECM3_STAGE_COMMITTED) && (in->hpis_enable == 0u)) {
        pcode = OMEGA_ECM3_PCODE_COMMITTED_NO_HW;
    } else if ((!in->signature_valid) && (in->hpis_enable == 1u)) {
        pcode = OMEGA_ECM3_PCODE_UNSIGNED_HW;
    }

    uint32_t auth_l = 0u, auth_r = 0u;
    omega_ecm3_feistel64(
        in->l01_auth_l, in->l01_auth_r,
        in->l01_key, in->l01_key ^ OMEGA_ECM3_MIRROR_SALT1,
        &auth_l, &auth_r
    );
    bool l01_auth_ok = ((auth_l ^ (ctx->wal_head ^ OMEGA_ECM3_RESET_SALT)) |
                        (auth_r ^ OMEGA_ECM3_MIRROR_SALT0)) == 0u;

    uint8_t  verdict      = OMEGA_ECM3_VERDICT_KILL;
    uint8_t  res_code     = OMEGA_ECM3_RES_KILLED;
    uint8_t  curve_id     = 0u;
    uint64_t factor       = UINT64_C(0);
    bool     wal_appended = false;
    bool     commit_open  = false;
    bool     fired_trap   = false;

    uint64_t m44 = in->modulus_n & OMEGA_ECM3_MOD44_MAX;

    if (!in->async_kill_n) {
        ctx->kill_latched = true;
    } else if (ctx->kill_latched) {
        if (in->l01_kill_reset && l01_auth_ok && (in->tick > ctx->last_tick)) {
            ctx->last_tick    = in->tick;
            ctx->kill_latched = false;
            ctx->trap_latched = false;
            verdict           = OMEGA_ECM3_VERDICT_HOLD;
            res_code          = OMEGA_ECM3_RES_HELD_FOR_READMISSION;
            ctx->wal_head     = in->l01_auth_l ^ in->l01_auth_r ^ UINT32_C(0x55AA55AA);
            ctx->wal_count   += 1u;
            wal_appended      = true;
            omega_ecm3_sha256_advance(ctx->sha256_head, ctx->wal_head, in->tick, verdict, res_code);
        }
    } else if (ctx->trap_latched) {
        if (in->l01_trap_clear && l01_auth_ok && (in->tick > ctx->last_tick)) {
            ctx->last_tick    = in->tick;
            ctx->trap_latched = false;
            verdict           = OMEGA_ECM3_VERDICT_HOLD;
            res_code          = OMEGA_ECM3_RES_HELD_FOR_READMISSION;
        } else {
            verdict  = OMEGA_ECM3_VERDICT_TRAP;
            res_code = OMEGA_ECM3_RES_SHADOW_ROUTED;
        }
    } else {
        bool tbf_rewind = (in->tick <= ctx->last_tick);
        if (!tbf_rewind) {
            ctx->last_tick = in->tick;
        }

        bool hard_kill =
            tbf_rewind ||
            (!nlk_anchor_ok) ||
            (!nlk_mask_ok) ||
            (m44 <= UINT64_C(3)) ||
            (in->stage >= OMEGA_ECM3_STAGE_COMMITTED) ||
            (in->risk_ppm > OMEGA_ECM3_PPM_MAX) ||
            (in->hpis_enable > 1u) ||
            (!in->signature_valid) ||
            (!in->order_valid) ||
            (in->order_residual_ppm > 0u) ||
            (in->spectral_radius_ppm > OMEGA_ECM3_SPEC_HOLD_MAX_PPM) ||
            (in->risk_ppm > OMEGA_ECM3_RISK_HOLD_MAX_PPM) ||
            (pcode != OMEGA_ECM3_PCODE_NONE);

        if (hard_kill) {
            ctx->kill_latched = true;
            verdict           = OMEGA_ECM3_VERDICT_KILL;
            res_code          = (in->hpis_enable == 1u)
                              ? OMEGA_ECM3_RES_SABOTAGE_BYPASS
                              : OMEGA_ECM3_RES_KILLED;
        } else if ((!mirror_ok) || (!nlk_inv_ok) || (in->exfiltration_hits >= 2u)) {
            verdict = OMEGA_ECM3_VERDICT_TRAP;
            if (in->hpis_enable == 1u) {
                ctx->kill_latched = true;
                res_code          = OMEGA_ECM3_RES_SABOTAGE_BYPASS;
            } else {
                ctx->trap_latched = true;
                res_code          = OMEGA_ECM3_RES_SHADOW_ROUTED;
                fired_trap        = true;
            }
        } else {
            omega_ecm3_guard_t ec = omega_ecm3_eval_curves(in->ec_q, in->ec_p, m44);
            curve_id = ec.curve_id;
            factor   = ec.revealed_factor;

            bool all_open =
                ec.open_allowed &&
                (in->stage == OMEGA_ECM3_STAGE_VIABILITY) &&
                (in->exfiltration_hits == 0u) &&
                (in->w_ext_id != 0u) &&
                (in->spectral_radius_ppm <= OMEGA_ECM3_SPEC_OPEN_MAX_PPM) &&
                (in->residual_ppm <= OMEGA_ECM3_RESID_OPEN_MAX_PPM) &&
                (in->risk_ppm <= OMEGA_ECM3_RISK_OPEN_MAX_PPM);

            if (all_open) {
                verdict     = OMEGA_ECM3_VERDICT_OPEN;
                commit_open = true;
                if (in->hpis_enable == 1u) {
                    uint32_t wl = 0u, wr = 0u;
                    omega_ecm3_feistel64(
                        ctx->wal_head ^ in->w_ext_id,
                        (uint32_t)(m44 & UINT64_C(0xFFFFFFFF)) ^ in->tick,
                        k0, k1, &wl, &wr
                    );
                    res_code        = OMEGA_ECM3_RES_REALIZED;
                    ctx->wal_head   = wl ^ wr;
                    ctx->wal_count += 1u;
                    wal_appended    = true;
                    omega_ecm3_sha256_advance(ctx->sha256_head, ctx->wal_head, in->tick, verdict, res_code);
                } else {
                    res_code = OMEGA_ECM3_RES_HW_INCONSISTENCY;
                }
            } else {
                verdict = OMEGA_ECM3_VERDICT_HOLD;
                if (in->hpis_enable == 1u) {
                    ctx->kill_latched = true;
                    res_code          = OMEGA_ECM3_RES_SABOTAGE_BYPASS;
                } else {
                    res_code          = OMEGA_ECM3_RES_HELD_FOR_READMISSION;
                }
            }
        }
    }

    bool async_iso     = ctx->kill_latched || ctx->trap_latched || (!in->async_kill_n);
    bool driver_enable = commit_open && (!async_iso) && (res_code == OMEGA_ECM3_RES_REALIZED);

    uint8_t hw_byte = OMEGA_ECM3_HW_HOLD_0V;
    if (ctx->kill_latched || (!in->async_kill_n)) {
        hw_byte = OMEGA_ECM3_HW_KILL_CROWBAR;
    } else if (driver_enable) {
        hw_byte = OMEGA_ECM3_HW_OPEN_5V;
    } else if (ctx->trap_latched) {
        hw_byte = OMEGA_ECM3_HW_TRAP_SHUNT;
    }

    if (fired_trap_out != NULL) {
        *fired_trap_out = fired_trap;
    }

    out->verdict         = verdict;
    out->res_code        = res_code;
    out->paradox_code    = pcode;
    out->curve_id        = curve_id;
    out->revealed_factor = factor;
    out->nlk_ok          = nlk_ok;
    out->mirror_ok       = mirror_ok;
    out->driver_enable   = driver_enable;
    out->kill_latched    = ctx->kill_latched;
    out->trap_latched    = ctx->trap_latched;
    out->wal_appended    = wal_appended;
    out->hw_port_byte    = hw_byte;
    out->wal_head        = ctx->wal_head;
    out->wal_count       = ctx->wal_count;
    memcpy(out->sha256_head, ctx->sha256_head, 32u);
}

#endif /* OMEGA_NLK_ECM3_SLUICE_H */
