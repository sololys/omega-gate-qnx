/*
 * nlk_ecm3_gate_resmgr.c — QNX 8.0 Resource Manager (/dev/nlk_ecm3_gate, SCHED_FIFO 25f)
 *
 * Implements L0 NLK + Genuine 3-Curve Weierstrass Lenstra-ECM ([2520]P_0) +
 * Phase Mirror v0.3 + Q_LP Paradox + RM(1,3) HPIS inside the QNX Neutrino 8.0
 * real-time safety cage:
 *   1. SCHED_FIFO priority 25f on _NTO_CHF_FIXED_PRIORITY | _NTO_CHF_DISCONNECT
 *      channel (strictly without _NTO_CHF_UNBLOCK).
 *   2. Hard clock lock (0 ns timer coalescing tolerance).
 *   3. Optional hardware port 0xE9 boot clamp (0x00 -> 0.00 V DC) prior to attach.
 *   4. Static mlockall-pinned context (0 malloc, 0 IEEE-754 FP).
 *   5. Permanent procmgr_ability() privilege drop + _NTO_IO_LEVEL_2 EPERM self-test.
 *   6. Hot-path discipline: HW clamp -> SHA-256 WAL -> MsgSendPulse(15f) -> MsgReply
 *      BEFORE any optional verbose UART output.
 */

#include "omega_cascade.h"
#include "omega_gate.h"
#include "omega_nlk_ecm3_sluice.h"
#include "qnx_rt_cage.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __QNX__

#include <devctl.h>
#include <errno.h>
#include <fcntl.h>
#include <hw/inout.h>
#include <sched.h>
#include <sys/dispatch.h>
#include <sys/iofunc.h>
#include <sys/iomsg.h>
#include <sys/mman.h>
#include <sys/neutrino.h>
#include <sys/resmgr.h>
#include <unistd.h>

static omega_ecm3_ctx_t g_ctx;
static bool             g_hw_io_enabled = false;
static uint64_t         g_hw_io_port    = 0xE9u;
static uintptr_t        g_hw_io_handle  = MAP_DEVICE_FAILED;
static bool             g_verbose       = false;
static int              g_d0_trap_fd    = -1;
static int              g_mirror_coid   = -1;

static inline void nlk_ecm3_hw_raw_out8(uint8_t val) {
    if (!g_hw_io_enabled || g_hw_io_handle == MAP_DEVICE_FAILED) {
        return;
    }
#ifdef __X86_64__
    out8((uint16_t)g_hw_io_handle, val);
#else
    out8(g_hw_io_handle, val);
#endif
}

static inline void nlk_ecm3_hw_apply(const omega_ecm3_out_t *out) {
    if (!g_hw_io_enabled || g_hw_io_handle == MAP_DEVICE_FAILED) {
        return;
    }
    if (out->driver_enable && !out->kill_latched) {
        /* 1-cycle 5.00 V strobe followed by immediate return to 0.00 V */
        nlk_ecm3_hw_raw_out8(OMEGA_ECM3_HW_OPEN_5V);
        nlk_ecm3_hw_raw_out8(OMEGA_ECM3_HW_HOLD_0V);
    } else {
        nlk_ecm3_hw_raw_out8(out->hw_port_byte);
    }
}

static int nlk_ecm3_io_devctl(resmgr_context_t *ctp, io_devctl_t *msg, RESMGR_OCB_T *ocb) {
    int sts = iofunc_devctl_default(ctp, msg, ocb);
    if (sts != _RESMGR_DEFAULT) {
        return sts;
    }

    if (msg->i.dcmd == OMEGA_DCMD_NLK_ECM3_EVAL) {
        if ((size_t)msg->i.nbytes < sizeof(omega_ecm3_io_t)) {
            return EBADMSG;
        }
        omega_ecm3_io_t *io = (omega_ecm3_io_t *)_DEVCTL_DATA(msg->i);
        omega_ecm3_in_t in_copy = io->req;
        omega_ecm3_out_t rep_out;
        bool fired_trap = false;

        omega_ecm3_step(&g_ctx, &in_copy, &rep_out, &fired_trap);

        /* 1. Hardware I/O clamp / strobe on port 0xE9 */
        nlk_ecm3_hw_apply(&rep_out);

        /* 2. Non-blocking 15f TRAP pulse toward /dev/d0_trap & mirror chamber */
        if (fired_trap) {
            if (g_d0_trap_fd >= 0) {
                (void)MsgSendPulse(g_d0_trap_fd, OMEGA_PRIO_TRAP_MIRROR,
                                   OMEGA_PULSE_TRAP_CODE, (int)in_copy.tick);
                g_ctx.trap_pulse_count++;
            }
            if (g_mirror_coid >= 0) {
                (void)MsgSendPulse(g_mirror_coid, OMEGA_PRIO_TRAP_MIRROR,
                                   OMEGA_PULSE_TRAP_CODE, (int)in_copy.tick);
                g_ctx.trap_pulse_count++;
            }
        }

        /* 3. Immediate client release BEFORE any UART logging */
        io->rep = rep_out;
        memset(&msg->o, 0, sizeof(msg->o));
        msg->o.ret_val = 0;
        msg->o.nbytes  = sizeof(omega_ecm3_io_t);
        (void)MsgReply(ctp->rcvid, EOK, &msg->o, sizeof(msg->o) + sizeof(omega_ecm3_io_t));

        /* 4. Optional off-hot-path telemetry */
        if (g_verbose) {
            printf("[nlk_ecm3_gate] tick=%" PRIu32 " v=0x%02x res=0x%02x cid=%u fac=%" PRIu64 " wal=0x%08" PRIx32 "\n",
                   in_copy.tick,
                   (unsigned)rep_out.verdict,
                   (unsigned)rep_out.res_code,
                   (unsigned)rep_out.curve_id,
                   rep_out.revealed_factor,
                   rep_out.wal_head);
            fflush(stdout);
        }
        return _RESMGR_NOREPLY;
    }

    if (msg->i.dcmd == OMEGA_DCMD_NLK_ECM3_ASYNC_KILL) {
        if ((size_t)msg->i.nbytes < sizeof(omega_ecm3_status_t)) {
            return EBADMSG;
        }
        (void)omega_ecm3_async_kill_assert(&g_ctx);
        nlk_ecm3_hw_raw_out8(OMEGA_ECM3_HW_KILL_CROWBAR);

        omega_ecm3_status_t *st = (omega_ecm3_status_t *)_DEVCTL_DATA(msg->i);
        st->wal_head         = g_ctx.wal_head;
        st->wal_count        = g_ctx.wal_count;
        st->trap_pulse_count = g_ctx.trap_pulse_count;
        st->kill_latched     = g_ctx.kill_latched ? 1u : 0u;
        st->trap_latched     = g_ctx.trap_latched ? 1u : 0u;
        memcpy(st->sha256_head, g_ctx.sha256_head, 32u);

        memset(&msg->o, 0, sizeof(msg->o));
        msg->o.ret_val = 0;
        msg->o.nbytes  = sizeof(omega_ecm3_status_t);
        (void)MsgReply(ctp->rcvid, EOK, &msg->o, sizeof(msg->o) + sizeof(omega_ecm3_status_t));
        return _RESMGR_NOREPLY;
    }

    if (msg->i.dcmd == OMEGA_DCMD_NLK_ECM3_STATUS) {
        if ((size_t)msg->i.nbytes < sizeof(omega_ecm3_status_t)) {
            return EBADMSG;
        }
        omega_ecm3_status_t *st = (omega_ecm3_status_t *)_DEVCTL_DATA(msg->i);
        st->wal_head         = g_ctx.wal_head;
        st->wal_count        = g_ctx.wal_count;
        st->trap_pulse_count = g_ctx.trap_pulse_count;
        st->kill_latched     = g_ctx.kill_latched ? 1u : 0u;
        st->trap_latched     = g_ctx.trap_latched ? 1u : 0u;
        memcpy(st->sha256_head, g_ctx.sha256_head, 32u);

        memset(&msg->o, 0, sizeof(msg->o));
        msg->o.ret_val = 0;
        msg->o.nbytes  = sizeof(omega_ecm3_status_t);
        (void)MsgReply(ctp->rcvid, EOK, &msg->o, sizeof(msg->o) + sizeof(omega_ecm3_status_t));
        return _RESMGR_NOREPLY;
    }

    return ENOTTY;
}

int main(int argc, char **argv) {
    omega_ecm3_init(&g_ctx);

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--hw-io-port") == 0 && (i + 1) < argc) {
            g_hw_io_port    = (uint64_t)strtoull(argv[++i], NULL, 0);
            g_hw_io_enabled = true;
        } else if (strcmp(argv[i], "--verbose") == 0) {
            g_verbose = true;
        }
    }

    struct sched_param sp;
    memset(&sp, 0, sizeof(sp));
    sp.sched_priority = OMEGA_PRIO_NLK_ECM3_GATE;
    (void)sched_setscheduler(0, SCHED_FIFO, &sp);

    uint32_t old_cp_ns  = 0u;
    uint64_t old_tol_ns = 0u;
    int clk_rc = omega_qnx_lock_hard_clock(&old_cp_ns, &old_tol_ns);
    if (clk_rc != EOK) {
        fprintf(stderr, "[nlk_ecm3_gate] FATAL: omega_qnx_lock_hard_clock failed (rc=%d)\n", clk_rc);
        return EXIT_FAILURE;
    }

    if (g_hw_io_enabled) {
        if (ThreadCtl(_NTO_TCTL_IO_LEVEL, (void *)_NTO_IO_LEVEL_1) == -1) {
            perror("[nlk_ecm3_gate] ThreadCtl(_NTO_IO_LEVEL_1)");
            return EXIT_FAILURE;
        }
        g_hw_io_handle = mmap_device_io(1u, g_hw_io_port);
        if (g_hw_io_handle == MAP_DEVICE_FAILED) {
            perror("[nlk_ecm3_gate] mmap_device_io");
            return EXIT_FAILURE;
        }
        nlk_ecm3_hw_raw_out8(OMEGA_ECM3_HW_HOLD_0V);
    }

    g_d0_trap_fd  = open(OMEGA_DEV_D0_TRAP, O_RDWR | O_NONBLOCK);
    g_mirror_coid = name_open(OMEGA_CASCADE_MIRROR_NAME, 0);
    if (g_mirror_coid < 0) {
        g_mirror_coid = name_open(OMEGA_TRAP_MIRROR_NAME, 0);
    }

    dispatch_t *dpp = omega_qnx_create_fixed_dispatch();
    if (!dpp) {
        if (g_hw_io_enabled) nlk_ecm3_hw_raw_out8(OMEGA_ECM3_HW_HOLD_0V);
        return EXIT_FAILURE;
    }

    resmgr_attr_t rattr;
    memset(&rattr, 0, sizeof(rattr));
    rattr.nparts_max   = 1;
    rattr.msg_max_size = 2048;

    static resmgr_connect_funcs_t connect_funcs;
    static resmgr_io_funcs_t      io_funcs;
    static iofunc_attr_t          attr;

    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs, _RESMGR_IO_NFUNCS, &io_funcs);
    io_funcs.devctl = nlk_ecm3_io_devctl;
    iofunc_attr_init(&attr, S_IFNAM | 0666, NULL, NULL);

    if (resmgr_attach(dpp, &rattr, OMEGA_DEV_NLK_ECM3_GATE, _FTYPE_ANY, 0,
                      &connect_funcs, &io_funcs, &attr) == -1) {
        perror("resmgr_attach /dev/nlk_ecm3_gate");
        if (g_hw_io_enabled) nlk_ecm3_hw_raw_out8(OMEGA_ECM3_HW_HOLD_0V);
        return EXIT_FAILURE;
    }

    if (omega_qnx_lock_memory_and_sandbox() != 0) {
        if (g_hw_io_enabled) nlk_ecm3_hw_raw_out8(OMEGA_ECM3_HW_HOLD_0V);
        return EXIT_FAILURE;
    }
    if (ThreadCtl(_NTO_TCTL_IO_LEVEL, (void *)_NTO_IO_LEVEL_2) != -1 || errno != EPERM) {
        if (g_hw_io_enabled) nlk_ecm3_hw_raw_out8(OMEGA_ECM3_HW_HOLD_0V);
        return EXIT_FAILURE;
    }

    printf("[nlk_ecm3_gate] QNX 8.0 Resource Manager active at %s (prio=%df FIXED_PRIORITY, 0ns_tol, LOCKED)\n",
           OMEGA_DEV_NLK_ECM3_GATE, OMEGA_PRIO_NLK_ECM3_GATE);
    fflush(stdout);

    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    while (1) {
        if (dispatch_block(ctp) == NULL) {
            if (g_hw_io_enabled) nlk_ecm3_hw_raw_out8(OMEGA_ECM3_HW_HOLD_0V);
            break;
        }
        dispatch_handler(ctp);
    }
    return EXIT_SUCCESS;
}

#else /* Host Linux compilation check */

int main(void) {
    omega_ecm3_ctx_t ctx;
    omega_ecm3_init(&ctx);
    uint32_t s = UINT32_C(0xC1275AA5);
    uint32_t q = UINT32_C(0x9E3779B9);
    if ((omega_ecm3_nlk_involute(omega_ecm3_nlk_involute(s, q), q) ^ s) != 0u) {
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}

#endif /* __QNX__ */
