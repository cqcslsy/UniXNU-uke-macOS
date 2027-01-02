/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* uke battery manager host test: verifies PR #242 ICL policy — never touch ICL on
 * PD/PD_DRP/PD_PPS (6..8), prefer BmRealType for SDP/CDP judgment, conservative SDP-only
 * ICL writes (never lowering firmware limit), and charge limit default off (0). */
#include "../ShengBattmgr.h"
#include <stdio.h>
#include <stdlib.h>

static void require(int ok, const char *message) { if (!ok) { fprintf(stderr, "FAIL: %s\n", message); exit(1); } }
static void put32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
static uint32_t le32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

struct usb_sim {
    int online, usb_type, usb_adapter, real_type;
    int32_t usb_max, usb_limit, vmax;
    unsigned icl_set_count, usb_set_count;
    uint32_t last_icl_value;
};

static uint32_t field_value(const struct usb_sim *s, uint32_t op, uint32_t prop, uint32_t *result) {
    *result = 0;
    if (op == SHENG_BATTMGR_OP_BATTERY_GET) {
        switch (prop) {
        case 0: return 1;      /* status: charging */
        case 1: return 1;      /* health */
        case 2: return 1;      /* present */
        case 3: return 3;      /* charge type */
        case 4: return 5000;   /* capacity 50.00% */
        case 5: return 100;    /* soh */
        case 6: return 3800000;
        case 7: return 3850000;
        case 8: return 4400000;
        case 9: return (uint32_t)(-1000000);
        case 10: return 0;     /* thermal level */
        case 12: return 1000000;
        case 13: return 2800;  /* 28.00 C */
        default: return 0;
        }
    }
    if (op == SHENG_BATTMGR_OP_USB_GET) {
        switch (prop) {
        case 0: return (uint32_t)s->online;
        case 1: return 5000000;
        case 2: return (uint32_t)s->vmax;
        case 3: return 500000;
        case 4: return (uint32_t)s->usb_max;
        case 5: return (uint32_t)s->usb_limit;
        case 6: return (uint32_t)s->usb_type;
        case 7: return (uint32_t)s->usb_adapter;
        default: return 0;
        }
    }
    if (op == SHENG_BATTMGR_OP_BOARD_GET) {
        switch (prop) {
        case 0x04: return 1;   /* authentic */
        case 0x05: return 1;   /* bap_match */
        case 0x08: if (s->real_type < 0) { *result = 1; return 0; } return (uint32_t)s->real_type;
        case 0x35: return 0;   /* input_suspend */
        case 0x36: return 0;   /* fastchg_mode */
        default: return 0;
        }
    }
    return 0;
}

static void run_cycle(ShengBattmgr *b, struct usb_sim *s) {
    uint8_t req[SHENG_BATTMGR_REQUEST_BYTES], rep[SHENG_BATTMGR_REQUEST_BYTES];
    for (unsigned guard = 0; guard < 2000; ++guard) {
        if (b->cursor == 0xff && !b->set_opcode && !b->set_in_flight) return;
        uint32_t n = sheng_battmgr_next(b, req);
        require(n == SHENG_BATTMGR_REQUEST_BYTES, "unexpected battmgr request size");
        const uint32_t op = le32(req + 8), prop = le32(req + 16), val = le32(req + 20);
        put32(rep, SHENG_BATTMGR_OWNER); put32(rep + 4, 1); put32(rep + 8, op); put32(rep + 12, prop);
        put32(rep + 20, 0);
        if (op == SHENG_BATTMGR_OP_USB_SET || op == SHENG_BATTMGR_OP_BATTERY_SET || op == SHENG_BATTMGR_OP_BOARD_SET) {
            require(b->set_in_flight, "unexpected SET without set_in_flight");
            if (op == SHENG_BATTMGR_OP_USB_SET) {
                s->usb_set_count++;
                if (prop == 5) { s->icl_set_count++; s->last_icl_value = val; s->usb_limit = (int32_t)val; }
            }
            put32(rep + 16, 0);
        } else {
            uint32_t result = 0, v = field_value(s, op, prop, &result);
            put32(rep + 16, v); put32(rep + 20, result);
        }
        require(sheng_battmgr_receive(b, rep, SHENG_BATTMGR_REQUEST_BYTES) != BmIgnored, "battmgr reply ignored");
    }
    require(0, "battmgr cycle did not settle");
}

static int icl_writes_for(int usb_type, int real_type, int usb_adapter, uint32_t sdp_limit, int32_t usb_max, int32_t usb_limit) {
    ShengBattmgr b;
    sheng_battmgr_init(&b);
    b.sdp_limit_ua = sdp_limit;
    struct usb_sim s = {1, usb_type, usb_adapter, real_type, usb_max, usb_limit, 5000000, 0, 0, 0};
    sheng_battmgr_refresh(&b, 1);
    run_cycle(&b, &s);
    return (int)s.icl_set_count;
}

int main(void) {
    ShengBattmgr b;
    sheng_battmgr_init(&b);
    require(b.charge_limit_pct == 0, "battmgr default charge_limit_pct must be 0 (off)");
    sheng_battmgr_set_charge_limit(&b, 85u);
    require(b.charge_limit_pct == 85u, "manual charge limit set failed");

    /* 1. Confirmed SDP raises ICL to sdp_limit_ua (never lowers an already higher limit). */
    {
        struct usb_sim s = {1, 1, 1, 1, 500000, 500000, 5000000, 0, 0, 0};
        sheng_battmgr_init(&b);
        sheng_battmgr_refresh(&b, 1);
        run_cycle(&b, &s);
        require(s.icl_set_count == 1 && s.last_icl_value == 900000u && b.charge_limit_pct == 0,
                "SDP did not raise ICL to default 900 mA");

        /* Explicit charge-limit=0 boot arg policy: 0 disables night charging SET. */
        sheng_battmgr_set_charge_limit(&b, 0);
        require(b.charge_limit_pct == 0, "charge_limit 0 did not disable bypass hold");
    }
    require(icl_writes_for(1, 1, 1, 1500000u, 500000, 500000) == 1, "SDP with 1500 mA config did not write ICL");
    {
        struct usb_sim s = {1, 1, 1, 1, 1500000, 1500000, 5000000, 0, 0, 0};
        sheng_battmgr_init(&b); b.sdp_limit_ua = 900000u;
        sheng_battmgr_refresh(&b, 1); run_cycle(&b, &s);
        require(s.icl_set_count == 0, "SDP must never lower existing 1.5 A firmware limit");
    }

    /* 2. PD / PD_DRP / PD_PPS never write ICL even when BmUsbMax >= 1.5 A and ICL is low. */
    for (int t = 6; t <= 8; ++t) {
        require(icl_writes_for(t, t, t, 1500000u, 3000000, 500000) == 0, "PD/DRP/PPS usb_type got ICL overwrite");
        require(icl_writes_for(1, t, 1, 1500000u, 3000000, 500000) == 0, "PD/DRP/PPS real_type got ICL overwrite");
        require(icl_writes_for(1, 0, t, 1500000u, 3000000, 500000) == 0, "PD/DRP/PPS adapter got ICL overwrite");
        require(icl_writes_for(t, 1, 1, 1500000u, 3000000, 500000) == 0, "PD usb_type with SDP real_type got ICL overwrite");
    }

    /* 3. Non-SDP types (CDP=3, DCP=2, Type-C=5) conservatively skip ICL writes too. */
    require(icl_writes_for(3, 3, 3, 1500000u, 3000000, 500000) == 0, "CDP wrote ICL (conservative SDP-only policy)");
    require(icl_writes_for(2, 2, 2, 1500000u, 3000000, 500000) == 0, "DCP wrote ICL");

    /* 4. RealType preferred over UsbType when RealType valid; UsbType used when RealType unavailable. */
    require(icl_writes_for(1, -1, 1, 900000u, 500000, 500000) == 1, "SDP with invalid RealType fell back to UsbType failed");
    require(icl_writes_for(1, 3, 1, 1500000u, 3000000, 500000) == 0, "CDP RealType over SDP UsbType should not write SDP ICL");

    puts("PASS uke battery manager: default charge_limit=0, PD/DRP/PPS 6..8 ICL protection, RealType priority, conservative SDP-only ICL");
    return 0;
}
