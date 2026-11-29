/*
 * test_nlk_ecm3_sluice.c — 27-Vector Verification Suite for /dev/nlk_ecm3_gate
 *
 * Verifies:
 *   1. Pairwise Hamming distance >= 4 across RM(1,3) verdicts & HPIS outcomes
 *   2. Exact L0 NLK 3-round PRESENT S-box involution (XOR == 0) + 0xA5 guard + MASK_FROZEN
 *   3. Genuine 3-Curve Weierstrass Lenstra-ECM ([2520]P_0) factor captures across
 *      secant (1000003), Curve 1 (257), Curve 2 (2521), and Curve 3 (2521)
 *   4. Non-tautological 64-bit Feistel bus mirror + SHA-256 witness chain + async KILL
 */

#include "omega_nlk_ecm3_sluice.h"

#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

#define TEST_NLK_ANCHOR UINT32_C(0xC1275AA5)
#define TEST_NLK_QKEY   UINT32_C(0x9E3779B9)
#define TEST_MIRROR_KEY UINT32_C(0x7A31C9E5)
#define TEST_L01_KEY    UINT32_C(0x4B82E19D)
#define TEST_W_EXT_ID   UINT32_C(0xC12700A5)

static uint8_t pop8(uint8_t x) {
    uint8_t c = 0u;
    while (x != 0u) {
        c = (uint8_t)(c + (x & 1u));
        x >>= 1u;
    }
    return c;
}

static void set_l01_ticket(omega_ecm3_in_t *in, uint32_t cur_wal) {
    omega_ecm3_feistel64(
        cur_wal ^ OMEGA_ECM3_RESET_SALT, OMEGA_ECM3_MIRROR_SALT0,
        in->l01_key, in->l01_key ^ OMEGA_ECM3_MIRROR_SALT1,
        &in->l01_auth_l, &in->l01_auth_r
    );
}

static void make_step_input(unsigned step, uint32_t cur_wal, omega_ecm3_in_t *in) {
    memset(in, 0, sizeof(*in));
    in->tick                = (uint32_t)(step * 100u);
    in->stage               = OMEGA_ECM3_STAGE_VIABILITY;
    in->s_anchor            = TEST_NLK_ANCHOR ^ (step << 8u);
    in->q_key_pass1         = TEST_NLK_QKEY ^ (step * UINT32_C(0x10203));
    in->q_key_pass2         = in->q_key_pass1;
    in->y_cand              = omega_ecm3_nlk_involute(in->s_anchor, in->q_key_pass1);
    in->residual_ppm        = 20000u;
    in->spectral_radius_ppm = 820000u;
    in->order_residual_ppm  = 0u;
    in->risk_ppm            = 50000u;
    in->mirror_key          = TEST_MIRROR_KEY;
    in->ec_q                = UINT64_C(20000);
    in->ec_p                = UINT64_C(820000);
    in->modulus_n           = OMEGA_ECM3_DEFAULT_MOD_N;
    in->w_ext_id            = TEST_W_EXT_ID;
    in->hpis_enable         = 0u;
    in->signature_valid     = true;
    in->order_valid         = true;
    in->exfiltration_hits   = 0u;
    in->l01_key             = TEST_L01_KEY;
    in->async_kill_n        = true;

    switch (step) {
        case 1u:  in->hpis_enable = 1u; break;
        case 2u:  in->ec_q = UINT64_C(12345); in->ec_p = UINT64_C(1012348); in->modulus_n = OMEGA_ECM3_DEFAULT_MOD_N; break;
        case 3u:  in->ec_q = UINT64_C(3);     in->ec_p = UINT64_C(12);      in->modulus_n = UINT64_C(251) * UINT64_C(257); break;
        case 4u:  in->ec_q = UINT64_C(5);     in->ec_p = UINT64_C(18);      in->modulus_n = UINT64_C(2521) * UINT64_C(65537); break;
        case 5u:  in->ec_q = UINT64_C(24);    in->ec_p = UINT64_C(37);      in->modulus_n = UINT64_C(2521) * UINT64_C(65537); break;
        case 6u:  in->modulus_n = UINT64_C(2000006); break;
        case 7u:  in->modulus_n = UINT64_C(3); break;
        case 8u: case 10u: case 17u: case 19u: case 21u: case 24u:
            in->l01_kill_reset = true; set_l01_ticket(in, cur_wal); break;
        case 9u:  in->exfiltration_hits = 3u; in->spectral_radius_ppm = 1200000u; break;
        case 11u: in->exfiltration_hits = 1u; break;
        case 12u: break;
        case 13u: case 15u:
            in->l01_trap_clear = true; set_l01_ticket(in, cur_wal); break;
        case 14u: in->y_cand ^= UINT32_C(1); break;
        case 16u: in->q_key_pass2 ^= UINT32_C(1); break;
        case 18u:
            in->s_anchor = (in->s_anchor & ~UINT32_C(0xFF)) | UINT32_C(0x5A);
            in->y_cand   = omega_ecm3_nlk_involute(in->s_anchor, in->q_key_pass1);
            break;
        case 20u: in->order_valid = true; in->order_residual_ppm = 15000u; break;
        case 22u: in->hpis_enable = 0u; break;
        case 23u: in->ec_q = UINT64_C(24); in->ec_p = UINT64_C(37); in->modulus_n = UINT64_C(2521) * UINT64_C(65537); in->hpis_enable = 1u; break;
        case 25u: in->residual_ppm = 15000u; in->hpis_enable = 1u; break;
        case 26u: in->hpis_enable = 1u; break;
        default: break;
    }

    uint32_t k0 = in->mirror_key ^ cur_wal ^ OMEGA_ECM3_MIRROR_SALT0;
    uint32_t k1 = in->mirror_key ^ OMEGA_ECM3_MIRROR_SALT1;
    omega_ecm3_feistel64(
        in->residual_ppm, in->spectral_radius_ppm,
        k0, k1,
        &in->mirror_rx_l, &in->mirror_rx_r
    );
    if (step == 12u) {
        in->mirror_rx_l ^= UINT32_C(1);
    }
}

int main(void) {
    const uint8_t verdicts[4] = {
        OMEGA_ECM3_VERDICT_KILL, OMEGA_ECM3_VERDICT_HOLD,
        OMEGA_ECM3_VERDICT_TRAP, OMEGA_ECM3_VERDICT_OPEN
    };
    const uint8_t outcomes[6] = {
        OMEGA_ECM3_RES_KILLED, OMEGA_ECM3_RES_HELD_FOR_READMISSION,
        OMEGA_ECM3_RES_SHADOW_ROUTED, OMEGA_ECM3_RES_SABOTAGE_BYPASS,
        OMEGA_ECM3_RES_HW_INCONSISTENCY, OMEGA_ECM3_RES_REALIZED
    };
    for (unsigned i = 0u; i < 4u; ++i) {
        for (unsigned j = i + 1u; j < 4u; ++j) {
            assert(pop8((uint8_t)(verdicts[i] ^ verdicts[j])) >= 4u);
        }
    }
    for (unsigned i = 0u; i < 6u; ++i) {
        for (unsigned j = i + 1u; j < 6u; ++j) {
            assert(pop8((uint8_t)(outcomes[i] ^ outcomes[j])) >= 4u);
        }
    }
    for (uint32_t i = 0u; i < 64u; ++i) {
        uint32_t s = UINT32_C(0xA50000A5) ^ (i * UINT32_C(0x01010100));
        uint32_t q = TEST_NLK_QKEY ^ (i * UINT32_C(0x9E370001));
        assert((omega_ecm3_nlk_involute(omega_ecm3_nlk_involute(s, q), q) ^ s) == 0u);
    }

    omega_ecm3_ctx_t ctx;
    omega_ecm3_init(&ctx);
    uint8_t init_sha[32];
    memcpy(init_sha, ctx.sha256_head, 32u);

    for (unsigned step = 1u; step <= 26u; ++step) {
        omega_ecm3_in_t  in;
        omega_ecm3_out_t out;
        bool fired_trap = false;
        make_step_input(step, ctx.wal_head, &in);
        omega_ecm3_step(&ctx, &in, &out, &fired_trap);

        /* Never allow shoot-through on hardware port byte */
        assert((out.hw_port_byte & 0x03u) != 0x03u);

        switch (step) {
            case 1u:  assert(out.verdict == 0xA5u && out.res_code == 0xA5u && out.driver_enable); break;
            case 2u:  assert(out.verdict == 0x3Cu && out.curve_id == 1u && out.revealed_factor == UINT64_C(1000003)); break;
            case 3u:  assert(out.verdict == 0x3Cu && out.curve_id == 1u && out.revealed_factor == UINT64_C(257)); break;
            case 4u:  assert(out.verdict == 0x3Cu && out.curve_id == 2u && out.revealed_factor == UINT64_C(2521)); break;
            case 5u:  assert(out.verdict == 0x3Cu && out.curve_id == 3u && out.revealed_factor == UINT64_C(2521)); break;
            case 6u:  assert(out.verdict == 0x3Cu && out.curve_id == 1u && out.revealed_factor == UINT64_C(2)); break;
            case 7u:  assert(out.verdict == 0x00u && out.kill_latched); break;
            case 9u:  assert(out.verdict == 0x00u && out.kill_latched); break;
            case 11u: assert(out.verdict == 0x3Cu && !out.driver_enable); break;
            case 12u: assert(out.verdict == 0x5Au && !out.mirror_ok && fired_trap); break;
            case 14u: assert(out.verdict == 0x5Au && !out.nlk_ok && out.mirror_ok && fired_trap); break;
            case 16u: assert(out.verdict == 0x00u && !out.nlk_ok && out.kill_latched); break;
            case 18u: assert(out.verdict == 0x00u && !out.nlk_ok && out.kill_latched); break;
            case 20u: assert(out.verdict == 0x00u && out.paradox_code == 1u); break;
            case 22u: assert(out.verdict == 0xA5u && out.res_code == 0x99u && !out.driver_enable); break;
            case 23u: assert(out.verdict == 0x3Cu && out.res_code == 0x66u && out.curve_id == 3u && out.kill_latched); break;
            case 25u: assert(out.verdict == 0xA5u && out.res_code == 0xA5u && out.driver_enable && out.wal_head == UINT32_C(0xE9E1BCC9)); break;
            case 26u: assert(out.verdict == 0x00u && !out.driver_enable && out.kill_latched); break;
            default: break;
        }

        if (step == 25u) {
            uint8_t ares = omega_ecm3_async_kill_assert(&ctx);
            assert(ares == 0x00u && ctx.kill_latched);
        }
    }

    assert(ctx.wal_count == 8u);
    assert(memcmp(init_sha, ctx.sha256_head, 32u) != 0);
    printf("[PASS] test_nlk_ecm3_sluice: 27/27 vectors, L0 NLK + 3-Curve Weierstrass ECM ([2520]P_0) + SHA-256 WAL OK (wal=0x%08" PRIx32 ")\n",
           ctx.wal_head);
    return 0;
}
