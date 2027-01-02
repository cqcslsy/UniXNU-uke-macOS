/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* uke MiPPS host test: verifies uke PMIC GLINK IDs, HMAC-SHA256 auth, PR #242
 * HostRole 3000 ms timeout / error fallback to SVID, -16 DP Alt-Mode abort,
 * finite 3x1000 ms whole-MiPPS retries and 15 s ChargeFailed periodic recovery. */
#include "../ShengChargeAuth.h"
#include <CommonCrypto/CommonHMAC.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void require(int ok, const char *message) { if (!ok) { fprintf(stderr, "FAIL: %s\n", message); exit(1); } }
static uint32_t word(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void store(uint8_t *p, uint32_t value) { for (unsigned i = 0; i < 4; i++) p[i] = (uint8_t)(value >> (8 * i)); }
static void hmac(const uint8_t *key, uint32_t n, const uint8_t *message, uint32_t bytes, uint8_t digest[32]) {
    CCHmac(kCCHmacAlgSHA256, key, n, message, bytes, digest);
}
static void unhex(uint8_t *out, const char *hex, unsigned count) {
    for (unsigned i = 0; i < count; ++i) {
        unsigned a = hex[2*i] <= '9' ? (unsigned)(hex[2*i]-'0') : (unsigned)(hex[2*i]-'a'+10);
        unsigned b = hex[2*i+1] <= '9' ? (unsigned)(hex[2*i+1]-'0') : (unsigned)(hex[2*i+1]-'a'+10);
        out[i] = (uint8_t)(a << 4 | b);
    }
}
static void random_bytes(void *out, uint32_t bytes) {
    static uint8_t nonce;
    const uint8_t offset = bytes > 1 ? ++nonce : 7; /* 7 % 10 -> deterministic seed index 7 */
    for (uint32_t i = 0; i < bytes; i++) ((uint8_t *)out)[i] = (uint8_t)(17 * i + offset);
}
/* uke property IDs (ShengChargeAuth.c) */
enum {
    UkeVerifyDigest = 0x01, UkeAuthentic = 0x04, UkeVdmBase = 0x13, UkeVdmDigest = 0x18,
    UkeVdmVerified = 0x19, UkeVdmCompensation = 0x1a, UkeVdmReverse = 0x1b,
    UkeAdapterId = 0x1d, UkeAdapterSvid = 0x1e, UkePdVerified = 0x1f, UkePdo2 = 0x20, UkeVdmState = 0x21
};
static const char *const adapter_key_hex[10] = {
    "5c4d4179da1501ed11747492e26083d96b8fbc73c82e7bdf5d3255c2a036a1dc",
    "4554ea907fc3250d2078bd6277d6cf0cb823e62258d087378af29c466b101026",
    "83d30625cb0f7ce6d49649ff4cfcf9cebe62469b57e31ba62d01de2810ff621a",
    "a1447305166b4a786df5ddd707a8360a7328ced7038487607fa21128a15d1864",
    "e4fb00afd15186af1a44502005d3d1b0b1e9d1a636a51c26349422e7dbadc273",
    "46b8cae9a46a3254ee551282cf07b7bb6b2ef12bf615463c239bb63b984e42a9",
    "eaf45b6ff3ccce769e82bd0b007b69c406a66b98f427a2bbe455d1ffcb1ecdcc",
    "e787db568b7d704d29cc50a2bb1e971f6f1fd7fe9604deb4d4a1a7a72c63ff42",
    "b5f704a75d0db54a0b5e731779949b321105adc9d5c0858c50efc9bf92892cf4",
    "df47cc3249833bdefeb4a04a257489fc7500d827b2b66b2689bded7ffe49465e"
};
static const uint8_t gauge_key[32] = {
    0x45,0xf0,0xf5,0xa0,0x23,0xb0,0x9a,0x74,0x37,0xd9,0xb8,0x5a,0x6e,0xa2,0x03,0x35,
    0x39,0x32,0x1d,0x54,0x37,0xb9,0x54,0x3f,0x3f,0x22,0x92,0xe0,0xc9,0x66,0xd6,0x75
};

struct firmware {
    uint8_t gauge_challenge[32], adapter_challenge[16];
    uint32_t gauges, verified, pd_verified, vdm, compensation;
    int corrupt, non_xiaomi, svid_zeros, pdo2_zeros, host_role_seen, require_host_for_svid;
    int host_mode; /* 0 = succeed, 1 = timeout (host_ready stays 0), 2 = host_ready=-95, 3 = host_ready=-16 */
    unsigned id_zeros, id_reads, vdm_state_errs;
    int inject_vdm_err;
    uint32_t pdo2_reads, svid_reads, vdm_writes, reverse_writes, pd_marks;
    unsigned step, first_pdo2_step, first_host_step, first_svid_step;
};

static unsigned answer(ShengChargeAuth *a, struct firmware *f, const uint8_t *request, unsigned bytes, uint8_t *reply) {
    const uint32_t opcode = word(request + 8), property = word(request + (bytes == 24 ? 16 : 12));
    memset(reply, 0, 52); store(reply, 32778); store(reply + 4, 1); store(reply + 8, opcode); store(reply + 12, property);
    if (opcode == 0x51) {
        if (property == UkeVerifyDigest) memcpy(f->gauge_challenge, request + 16, 32);
        else if (property == UkeAuthentic) f->gauges = word(request + 20);
        else if (property > UkeVdmBase && property <= UkeVdmDigest) {
            f->vdm = property - UkeVdmBase; f->vdm_writes++;
            if (property == UkeVdmDigest)
                for (unsigned i = 0; i < 16; i++) f->adapter_challenge[i] = request[16 + (i & ~3u) + 3 - (i & 3u)];
        } else if (property == UkeVdmVerified) f->verified = word(request + 20);
        else if (property == UkeVdmReverse) { f->reverse_writes++; f->vdm = 8; }
        else if (property == UkeVdmCompensation) f->compensation = word(request + 20);
        else if (property == UkePdVerified) { f->pd_verified = word(request + 20); f->pd_marks++; }
        return 24;
    }
    if (property == UkeVerifyDigest) {
        hmac(gauge_key, 32, f->gauge_challenge, 32, reply + 16); return 48;
    }
    if (property == UkeVdmDigest) {
        uint8_t key[32], message[20], digest[32];
        unhex(key, adapter_key_hex[a->seed_index % 10], 32);
        memcpy(message, f->adapter_challenge, 16);
        memcpy(message + 16, "\x12\x34\x56\x78", 4);
        hmac(key, 32, message, 20, digest);
        if (f->corrupt) digest[0] ^= 1;
        memset(key, 0, sizeof key);
        for (unsigned i = 0; i < 16; i++) reply[16 + i] = digest[(i & ~3u) + 3 - (i & 3u)];
        return 32;
    }
    uint32_t value = 0;
    if (property == UkeAuthentic) value = f->gauges;
    else if (property == UkeAdapterSvid) {
        if (a->state == ChargeAdapterCheck) {
            f->svid_reads++;
            if (!f->first_svid_step) f->first_svid_step = ++f->step;
            if (f->require_host_for_svid && !f->host_role_seen) value = 0;
            else if (f->svid_zeros > 0) { f->svid_zeros--; value = 0; }
            else value = f->non_xiaomi ? 0x8086 : 0x2717;
        } else value = 0x2717;
    } else if (property == UkePdo2) {
        if (a->state == ChargeAdapterCheck) {
            f->pdo2_reads++;
            if (!f->first_pdo2_step) f->first_pdo2_step = ++f->step;
            if (f->pdo2_zeros > 0) { f->pdo2_zeros--; value = 0; }
            else value = 0x2d12c;
        } else value = 0x2d12c;
    } else if (property == UkeVdmState) value = f->vdm;
    else if (property == UkeAdapterId) {
        if (a->state == ChargeAdapterId) {
            f->id_reads++; value = f->id_zeros ? 0 : 0x12345678; if (f->id_zeros) f->id_zeros--;
        } else value = 0x12345678;
    }
    store(reply + 16, value);
    return 24;
}

static void step_one(ShengChargeAuth *a, struct firmware *f, uint64_t *time) {
    uint64_t now = *time;
    uint8_t request[52], reply[52];
    if (a->state == ChargeHostRole) {
        if (!f->first_host_step) f->first_host_step = ++f->step;
        if (f->host_mode == 0) { a->host_ready = 1; f->host_role_seen = 1; }
        else if (f->host_mode == 2) a->host_ready = -95;
        else if (f->host_mode == 3) a->host_ready = -16;
        else a->host_ready = 0;
    }
    if (now < a->due_ms) now = a->due_ms;
    unsigned bytes = sheng_charge_auth_next(a, now, request);
    if (!bytes) { *time = now + 10; return; }
    unsigned n = answer(a, f, request, bytes, reply);
    if (f->inject_vdm_err && a->state == ChargeVdmState && f->vdm_state_errs < 2 && a->vdm_command == 2) {
        f->vdm_state_errs++;
        store(reply + 20, 5); /* transient non-zero status -> keep polling */
    }
    require(sheng_charge_auth_receive(a, reply, n, now), "Authentication reply was not accepted");
    require(f->reverse_writes == 0, "uke must never send VdmReverse (cmd 8 / 0x1b)");
    *time = now;
}

static void complete(ShengChargeAuth *a, struct firmware *f, uint64_t *time, unsigned max_steps) {
    unsigned guard = 0;
    while (a->state != ChargeDone && a->state != ChargeFailed && guard++ < max_steps)
        step_one(a, f, time);
    require(guard < max_steps, "Authentication did not converge within step budget");
}

static void run_happy_and_delayed(void) {
    ShengChargeAuth a;
    const ShengChargeCrypto crypto = {random_bytes, hmac};
    struct firmware delayed = {.svid_zeros = 2, .pdo2_zeros = 1, .require_host_for_svid = 1};
    sheng_charge_auth_init(&a, &crypto); sheng_charge_auth_observe(&a, 1, 6, 0);
    uint64_t now = 0;
    complete(&a, &delayed, &now, 500);
    require(a.state == ChargeDone && a.adapter_verified == 1 && a.gauge_verified == 1 &&
            delayed.pd_verified == 1 && delayed.verified == 1 && delayed.host_role_seen &&
            delayed.reverse_writes == 0, "uke happy path MiPPS failed");
    require(a.retries >= 3 && delayed.first_pdo2_step > 0 &&
            delayed.first_host_step > delayed.first_pdo2_step && delayed.first_svid_step > delayed.first_host_step,
            "uke PR #166 host-role-before-SVID ordering broken");

    /* Non-Xiaomi SVID stops cleanly at ChargeDone without forcing PD verification. */
    struct firmware standard = {.non_xiaomi = 1, .host_mode = 0};
    sheng_charge_auth_init(&a, &crypto); sheng_charge_auth_observe(&a, 1, 8, 0);
    now = 0;
    complete(&a, &standard, &now, 500);
    require(a.state == ChargeDone && !a.adapter_verified && standard.pd_verified == 0,
            "Non-Xiaomi SVID did not finish cleanly at ChargeDone");

    /* USB disconnect resets authentication state. */
    sheng_charge_auth_observe(&a, 0, 0, now);
    require(!a.online && !a.pending && a.state == ChargeIdle, "USB disconnect did not reset auth state");
}

static void host_role_fallback(void) {
    ShengChargeAuth a;
    const ShengChargeCrypto crypto = {random_bytes, hmac};
    for (int mode = 1; mode <= 3; ++mode) {
        struct firmware f = {0}; f.host_mode = mode;
        sheng_charge_auth_init(&a, &crypto); sheng_charge_auth_observe(&a, 1, 6, 0);
        uint64_t now = 0, host_start = 0, first_svid_at = 0;
        int svid_seen = 0;
        uint32_t pdo2_after_svid = 0;
        for (unsigned g = 0; g < 600 && a.state != ChargeDone && a.state != ChargeFailed; ++g) {
            if (a.state == ChargeHostRole) {
                if (!host_start) host_start = (a.due_ms > now ? a.due_ms : now);
                if (mode == 1) a.host_ready = 0;
                else if (mode == 2) a.host_ready = -95;
                else a.host_ready = -16;
            }
            if (now < a.due_ms) now = a.due_ms;
            uint8_t req[52], rep[52];
            uint32_t n = sheng_charge_auth_next(&a, now, req);
            if (!n) { now += 10; continue; }
            uint32_t op = word(req + 8), prop = word(req + (n == 24 ? 16 : 12));
            if (a.state == ChargeAdapterCheck && op == 0x50 && prop == UkeAdapterSvid && host_start && !first_svid_at) {
                first_svid_at = now; svid_seen = 1;
            } else if (a.state == ChargeAdapterCheck && op == 0x50 && prop == UkePdo2 && first_svid_at) {
                pdo2_after_svid++;
            }
            unsigned rn = answer(&a, &f, req, n, rep);
            require(sheng_charge_auth_receive(&a, rep, rn, now), "fallback test reply rejected");
            require(f.reverse_writes == 0, "fallback sent forbidden VdmReverse");
        }
        if (mode == 1 || mode == 2) {
            require(svid_seen, "HostRole timeout/error did not fall back to SVID read");
            require(a.state == ChargeDone && a.adapter_verified == 1, "SVID fallback did not complete MiPPS auth");
            require(pdo2_after_svid == 0, "SVID fallback repeated PDO2 stage after HostRole timeout");
            if (mode == 1)
                require(first_svid_at - host_start >= 3000 && first_svid_at - host_start < 3200,
                        "HostRole timeout fallback did not occur at ~3000 ms");
        } else {
            require(!svid_seen && a.state == ChargeFailed && a.result == -16,
                    "DP Alt-Mode (-16) did not abort cleanly without probing SVID");
            uint8_t req[52];
            require(sheng_charge_auth_next(&a, now + 60000, req) == 0 &&
                    sheng_charge_auth_wait_ms(&a, now) == 0, "DP Alt-Mode (-16) must stay parked until unplug");
        }
    }
}

static void vdm_and_adapterid_retries(void) {
    ShengChargeAuth a;
    const ShengChargeCrypto crypto = {random_bytes, hmac};
    struct firmware f = {.id_zeros = 14, .inject_vdm_err = 1};
    sheng_charge_auth_init(&a, &crypto); sheng_charge_auth_observe(&a, 1, 6, 0);
    uint64_t now = 0;
    complete(&a, &f, &now, 500);
    require(a.state == ChargeDone && a.adapter_verified == 1 && f.id_reads == 15 && f.vdm_state_errs == 2,
            "AdapterId 15x100ms retry or transient VdmState polling failed");
}

static void whole_mipps_retry_and_recovery(void) {
    ShengChargeAuth a;
    const ShengChargeCrypto crypto = {random_bytes, hmac};

    /* Flaky HMAC mismatch recovers on 2nd attempt with 1000 ms backoff. */
    struct firmware flaky = {.corrupt = 1};
    sheng_charge_auth_init(&a, &crypto); sheng_charge_auth_observe(&a, 1, 6, 0);
    uint64_t now = 0;
    unsigned guard = 0;
    while (a.state != ChargeDone && a.state != ChargeFailed && guard++ < 1200) {
        if (flaky.corrupt && flaky.pd_marks == 1) flaky.corrupt = 0; /* 2nd attempt succeeds */
        uint8_t prev_attempts = a.mipps_attempts;
        step_one(&a, &flaky, &now);
        if (a.mipps_attempts != prev_attempts) {
            require(a.state == ChargeAdapterCheck && a.due_ms == now + 1000 && a.result == 0,
                    "Fast whole-MiPPS retry did not schedule 1000 ms backoff with clean result");
        }
    }
    require(a.state == ChargeDone && a.adapter_verified == 1 && a.mipps_attempts == 1,
            "Whole-MiPPS retry did not recover on 2nd attempt");

    /* Persistent failure stops fast retry after 3 attempts, then recovers via 15s ChargeFailed timer. */
    struct firmware bad = {.corrupt = 1};
    sheng_charge_auth_init(&a, &crypto); sheng_charge_auth_observe(&a, 1, 6, 0);
    now = 0;
    complete(&a, &bad, &now, 1500);
    require(a.state == ChargeFailed && !a.adapter_verified && a.mipps_attempts == 3 && a.result != 0 &&
            bad.pdo2_reads == 3, "Persistent MiPPS failure did not stop after 3 whole-flow attempts");

    const uint64_t fail_at = now;
    require(a.due_ms >= fail_at + 14000 && sheng_charge_auth_wait_ms(&a, now) > 10000,
            "ChargeFailed slow retry did not arm a 15s timer");
    uint8_t req[52];
    require(sheng_charge_auth_next(&a, a.due_ms - 1, req) == 0, "ChargeFailed retried before due_ms backoff");

    bad.corrupt = 0;
    now = a.due_ms;
    guard = 0;
    while (a.state != ChargeDone && guard++ < 800)
        step_one(&a, &bad, &now);
    require(a.state == ChargeDone && a.adapter_verified == 1, "ChargeFailed 15s periodic recovery did not restore MiPPS");

    sheng_charge_auth_observe(&a, 0, 0, now + 100);
    require(!a.online && !a.pending, "Unplug after recovery did not reset online state");
}

int main(void) {
    run_happy_and_delayed();
    host_role_fallback();
    vdm_and_adapterid_retries();
    whole_mipps_retry_and_recovery();
    puts("PASS uke charge authentication: uke PMIC IDs, HMAC, single gauge, no reverse, PDO2->HostRole->SVID, HostRole 3000ms/-95 SVID fallback, -16 DP guard, AdapterId retry, 3x1s whole-MiPPS retry and 15s periodic recovery");
    return 0;
}
