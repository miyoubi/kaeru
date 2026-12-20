//
// SPDX-FileCopyrightText: 2026 SubQ
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include <board_ops.h>

// ---- persistent breadcrumbs --------------------------------------------
#define CRUMB_OFF 0x13FF000
#define CRUMB_MAGIC 0x4B524155

static void crumb(uint32_t stage, uint32_t a, uint32_t b) {
    uint32_t buf[6] = {CRUMB_MAGIC, stage, a, b, 0, 0};
    ((long (*)(const char*, long long, uint32_t*, size_t))(0x4C4617D8 | 1))(
        "expdb", CRUMB_OFF, buf, sizeof(buf));
}

static void crumb_read(void) {
    uint32_t buf[6] = {0};
    ((long (*)(const char*, long long, uint32_t*, size_t))(CONFIG_PARTITION_READ_ADDRESS | 1))(
        "expdb", CRUMB_OFF, buf, sizeof(buf));
    char msg[64];
    npf_snprintf(msg, sizeof(msg), "crumb %x %x %x %x", buf[0], buf[1], buf[2], buf[3]);
    fastboot_info(msg);
}

static void cmd_crumbtest(const char* arg, void* data, unsigned sz) {
    (void)arg; (void)data; (void)sz;
    crumb(0xAA, 0x1234, 0x5678);
    crumb_read();
    fastboot_okay("");
}

static void cmd_bread(const char* arg, void* data, unsigned sz) {
    (void)arg; (void)data; (void)sz;
    crumb_read();
    fastboot_okay("");
}

FASTBOOT_CMD(crumbtest, "oem crumbtest", cmd_crumbtest, 1);
FASTBOOT_CMD(bread, "oem bread", cmd_bread, 1);

// ---- fastboot boot (iQOO-style image redirect) --------------------------
// The normal boot flow loads and verifies the storage image first, then
// gathers its boot parameters through a few getters. When a fastboot
// download armed the redirect, the loader wrapper swaps the image source,
// size and capacity to the fastboot buffer before those getters run.
#define BOOT_MAGIC    0x4B524155
#define STORAGE_LOADER 0x4C47000C
#define BOOT_FLOW      0x4C42E208

static volatile uint32_t boot_magic;
static volatile uint32_t boot_src;
static volatile uint32_t boot_size;

static uint32_t loader_hook(uint32_t slot, uint32_t addr) {
    uint32_t ret = ((uint32_t (*)(uint32_t, uint32_t))(STORAGE_LOADER | 1))(slot, addr);

    if (boot_magic == BOOT_MAGIC) {
        *(volatile uint32_t *)0x4C54EB0C = boot_src;
        *(volatile uint32_t *)0x4C56B538 = boot_size;
        uint32_t *cap = *(uint32_t **)0x4C54EA90;
        if (cap) {
            *cap = 0x4000000;
        }
        boot_magic = 0;
        crumb(0x55, slot, boot_src);
    }

    return ret;
}

static void cmd_boot(const char* arg, void* data, unsigned sz) {
    (void)arg;
    uint32_t* h = (uint32_t*)data;

    if (sz < 0x30 || h[0] != 0x52444E41) { // "ANDR"
        fastboot_fail("not a boot image");
        return;
    }

    boot_src = (uint32_t)data + h[9]; // + page size
    boot_size = h[2];                // kernel size
    boot_magic = BOOT_MAGIC;
    crumb(1, h[2], h[9]);

    video_printf("booting downloaded image...\n");
    fastboot_info("booting downloaded image...");

    uint32_t old = get_bootmode();
    set_bootmode(BOOTMODE_NORMAL);
    ((void (*)(void))(BOOT_FLOW | 1))();
    set_bootmode(old);
    boot_magic = 0;

    fastboot_fail("boot flow returned");
}

FASTBOOT_CMD(boot, "boot", cmd_boot, 1);

// ---- clear pending recovery state --------------------------------------
// Recovery commands live in the first block of the misc partition and are
// normally cleared by recovery itself. If recovery fails to start they stay
// set and LK retries forever. This command zeroes that block and clears the
// persistent reboot-recovery flag as well.
#define PARTITION_WRITE 0x4C4617D8
#define CLEAR_BOOT_FLAG 0x4C420CDC

static void cmd_clearmisc(const char* arg, void* data, unsigned sz) {
    (void)arg;
    (void)data;
    (void)sz;

    static uint8_t zero[0x800];

    long r = ((long (*)(const char*, long long, uint8_t*, size_t))(PARTITION_WRITE | 1))(
        "misc", 0, zero, sizeof(zero));

    ((void (*)(int))(CLEAR_BOOT_FLAG | 1))(0);

    if (r < 0) {
        fastboot_fail("failed to clear misc");
        return;
    }
    fastboot_okay("misc cleared");
}

FASTBOOT_CMD(clearmisc, "oem clearmisc", cmd_clearmisc, 1);


#if defined(CONFIG_OPPO_PDSM00)
#define BOARD_NAME "OPPO Reno 5 Pro 5G (PDSM00)"
#else
#define BOARD_NAME "OPPO Reno 5 Pro 5G (CPH2201)"
#endif

static void late_init_hook(void);

// Spoofed replacement for seccfg_get_lock_state(): report the bootloader as
// locked while the real seccfg state is left untouched.
static int spoof_lock_state(uint32_t *lock_state) {
    if (lock_state) {
        *lock_state = LKS_LOCK;
    }
    return 0;
}

// Applied from board_late_init (after platform_init has already synced the
// RPMB boot info), so enabling the spoof never rewrites persistent state.
static void apply_lock_spoof(void) {
    uint32_t addr = 0;

    addr = SEARCH_PATTERN(LK_START, LK_END, 0xB1D0, 0xB510, 0x4604, 0xF7FF, 0xFFDD);
    if (addr) {
        printf("Found seccfg_get_lock_state at 0x%08X\n", addr);
        PATCH_BRANCH(addr, (void *)spoof_lock_state);
    }

    addr = SEARCH_PATTERN(LK_START, LK_END, 0xBB3B, 0x4A91, 0x447A);
    if (addr) {
        printf("Found AVB device state branch at 0x%08X\n", addr);
        NOP(addr, 1);
    }

    addr = SEARCH_PATTERN(LK_START, LK_END, 0x2B03, 0xD807, 0xE8DF);
    if (addr) {
        printf("Found verifiedbootstate switch at 0x%08X\n", addr);
        PATCH_MEM(addr, 0x2300);
    }
}

// OPPO boot-mode fixup, hooked at 0x4C40485E. It runs before LK's key
// handling and may short-circuit it by returning 1, so log the decision and
// convert a recovery result into fastboot.
#define OPPO_BOOTMODE_FIXUP 0x4C429354

// Latched when Volume Up is seen during the early fixup, so the late check
// still knows about it even if the key was released by then.
static volatile int early_volume_up;

static int oppo_bootmode_hook(void) {
    int ret = ((int (*)(void))(OPPO_BOOTMODE_FIXUP | 1))();
    bootmode_t mode = get_bootmode();

    if (mode == BOOTMODE_RECOVERY) {
        set_bootmode(BOOTMODE_FASTBOOT);
        printf("[kaeru] recovery -> fastboot\n");
    } else if (mtk_detect_key(0x11)) {
        // Volume Up held this early: remember it for the late init.
        early_volume_up = 1;
    }

    return ret;
}

// kaeru bootloader lock spoofing control command.
FASTBOOT_CMD(bldr_spoof, "oem bldr_spoof", cmd_spoof_bootloader_lock, 1);

void board_early_init(void) {
    printf("Entering early init for %s\n", BOARD_NAME);

    uint32_t addr = 0;

    // BBK's fastboot unlock token verification: force success so fastboot
    // is not rebooted out from under us.
    addr = SEARCH_PATTERN(LK_START, LK_END, 0xB5F0, 0xF5AD, 0x5D92, 0xB085);
    if (addr) {
        printf("Found fastboot_unlock_verify at 0x%08X\n", addr);
        FORCE_RETURN(addr, 0);
    }

    // OEM unlock permission flag (last word of frp): force it to 1.
    addr = SEARCH_PATTERN(LK_START, LK_END, 0xB5F0, 0x4605, 0x4C18, 0xB083);
    if (addr) {
        printf("Found get_unlock_allowed at 0x%08X\n", addr);
        PATCH_MEM(addr, 0x2101, 0x6001, 0x2000, 0x4770);
    }

    // Skip the orange state warning and its 5 second delay.
    addr = SEARCH_PATTERN(LK_START, LK_END, 0x2B02, 0xD00A, 0x2B03);
    if (addr) {
        printf("Found orange state warning at 0x%08X\n", addr + 2);
        NOP(addr + 2, 1);
    }

    // Hook OPPO's boot-mode fixup: recovery is turned into fastboot.
    printf("Hooking OPPO bootmode fixup call at 0x4C40485E\n");
    PATCH_CALL(0x4C40485E, (void *)oppo_bootmode_hook, TARGET_THUMB);

    // Keep fastboot writable no matter what the lock state reports (spoofed
    // or real). The locked-state gate and the security gate are disabled
    // unconditionally, and the seccfg assertion helper is forced to report
    // success.
    addr = SEARCH_PATTERN(LK_START, LK_END, 0xB1C8, 0x4820, 0x4478);
    if (addr) {
        printf("Found fastboot locked-state gate at 0x%08X\n", addr);
        NOP(addr, 1);
    }

    addr = SEARCH_PATTERN(LK_START, LK_END, 0x68FB, 0x2B00, 0xD1E6);
    if (addr) {
        printf("Found fastboot security gate at 0x%08X\n", addr + 4);
        PATCH_MEM(addr + 4, 0xE7E6);
    }

    FORCE_RETURN(0x4C484180, 1);

    // kaeru's late-init mechanism replaces an app() pointer in the apps
    // table, but this LK calls app() directly from bootstrap2 and has no
    // such pointer. Hook the actual bl to app() so board_late_init() runs.
    printf("Hooking app() call at 0x4C429D10\n");
    PATCH_CALL(0x4C429D10, (void *)late_init_hook, TARGET_THUMB);

    // Wrap the storage/AVB loader in the boot flow so an armed fastboot
    // download can redirect the image source afterwards.
    PATCH_CALL(0x4C42E250, (void *)loader_hook, TARGET_THUMB);
    PATCH_CALL(0x4C42E37C, (void *)loader_hook, TARGET_THUMB);
    PATCH_CALL(0x4C42E3CC, (void *)loader_hook, TARGET_THUMB);
}

void board_late_init(void) {
    printf("Entering late init for %s\n", BOARD_NAME);

    // Volume Down + Power is forced to fastboot by the OPPO fixup hook, so
    // recovery uses Volume Up + Power. The keypad key codes are read from
    // LK's kpd config structure (pointer at 0x4C54EB84, codes at
    // +0x138/+0x13C) and checked once app() is about to start, so the key
    // only needs to be held at that point rather than for a long period.
    if (get_bootmode() != BOOTMODE_FASTBOOT) {
        // Force the keypad config to be loaded before reading it.
        mtk_detect_key(0);

        uint32_t kpd = *(volatile uint32_t *)0x4C54EB84;
        if (kpd) {
            uint16_t key1 = *(volatile uint16_t *)(kpd + 0x138);
            uint16_t key2 = *(volatile uint16_t *)(kpd + 0x13c);
            int d1 = (key1 && key1 != 0xffff) ? mtk_detect_key(key1) : 0;
            int d2 = (key2 && key2 != 0xffff) ? mtk_detect_key(key2) : 0;
            int dr = mtk_detect_key(0x11); // hw reset key
            int dp = mtk_detect_key(0x08); // hw power key
            int du = mtk_detect_key(0x14); // volume up gpio

            char buf[96];
            npf_snprintf(buf, sizeof(buf),
                         "early=%d k1=%x k2=%x d1=%d d2=%d rst=%d pwr=%d up=%d",
                         early_volume_up, key1, key2, d1, d2, dr, dp, du);
            set_env("kaeru_keys", buf);
            fastboot_publish("kaeru-keys", buf);

            if (early_volume_up || d1) {
                printf("Volume up held (0x%x/0x%x), forcing recovery\n", key1, key2);
                set_bootmode(BOOTMODE_RECOVERY);
            }
        }
    }

    int spoofing = is_spoofing_enabled();
    fastboot_publish("is-spoofing", spoofing ? "1" : "0");

    if (!spoofing) {
        printf("Bootloader lock status spoofing disabled.\n");
        return;
    }

    printf("Bootloader lock status spoofing enabled, applying patches.\n");
    apply_lock_spoof();
}

// Runs in place of the bootstrap2 -> app() call: perform the late port
// initialization and then enter the real app().
static void late_init_hook(void) {
    board_late_init();
    ((void (*)(void *))(CONFIG_APP_ADDRESS | 1))(0);
}
