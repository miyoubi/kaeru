//
// SPDX-FileCopyrightText: 2026 SubQ
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include <board_ops.h>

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

    // Redirect seccfg_get_lock_state() to our spoofed implementation.
    addr = SEARCH_PATTERN(LK_START, LK_END, 0xB1D0, 0xB510, 0x4604, 0xF7FF, 0xFFDD);
    if (addr) {
        printf("Found seccfg_get_lock_state at 0x%08X\n", addr);
        PATCH_BRANCH(addr, (void *)spoof_lock_state);
    } else {
        printf("seccfg_get_lock_state pattern not found!\n");
    }

    // Fastboot security gates reject commands once the lock state is
    // spoofed. The device is physically unlocked, so drop the "not allowed
    // in locked state" branch...
    addr = SEARCH_PATTERN(LK_START, LK_END, 0xB1C8, 0x4820, 0x4478);
    if (addr) {
        printf("Found fastboot locked-state gate at 0x%08X\n", addr);
        NOP(addr, 1);
    } else {
        printf("fastboot locked-state gate pattern not found!\n");
    }

    // ...and always skip the "not support on security" failure path.
    addr = SEARCH_PATTERN(LK_START, LK_END, 0x68FB, 0x2B00, 0xD1E6);
    if (addr) {
        printf("Found fastboot security gate at 0x%08X\n", addr + 4);
        PATCH_MEM(addr + 4, 0xE7E6);
    } else {
        printf("fastboot security gate pattern not found!\n");
    }

    // Report a green verified boot state and a locked AVB device state.
    addr = SEARCH_PATTERN(LK_START, LK_END, 0xBB3B, 0x4A91, 0x447A);
    if (addr) {
        printf("Found AVB device state branch at 0x%08X\n", addr);
        NOP(addr, 1);
    } else {
        printf("AVB device state branch pattern not found!\n");
    }

    addr = SEARCH_PATTERN(LK_START, LK_END, 0x2B03, 0xD807, 0xE8DF);
    if (addr) {
        printf("Found verifiedbootstate switch at 0x%08X\n", addr);
        PATCH_MEM(addr, 0x2300);
    } else {
        printf("verifiedbootstate switch pattern not found!\n");
    }
}

// kaeru bootloader lock spoofing control command.
FASTBOOT_CMD(bldr_spoof, "oem bldr_spoof", cmd_spoof_bootloader_lock, 1);

void board_early_init(void) {
    printf("Entering early init for OPPO Reno 5 Pro 5G (CPH2201)\n");

    uint32_t addr = 0;

    // BBK's fastboot unlock token verification. The function returns 0 when
    // the OPPO-signed unlock token is valid, and a negative error otherwise.
    // The caller reboots the device on failure, which is what makes fastboot
    // unusable on a stock bootloader. Force it to report success.
    addr = SEARCH_PATTERN(LK_START, LK_END, 0xB5F0, 0xF5AD, 0x5D92, 0xB085);
    if (addr) {
        printf("Found fastboot_unlock_verify at 0x%08X\n", addr);
        FORCE_RETURN(addr, 0);
    } else {
        printf("fastboot_unlock_verify pattern not found!\n");
    }

    // OEM unlock permission flag, read from the last word of the frp
    // partition. If it is 0 the unlock flow aborts before asking for
    // confirmation. Write 1 to the output variable and return success.
    addr = SEARCH_PATTERN(LK_START, LK_END, 0xB5F0, 0x4605, 0x4C18, 0xB083);
    if (addr) {
        printf("Found get_unlock_allowed at 0x%08X\n", addr);
        PATCH_MEM(addr, 0x2101, 0x6001, 0x2000, 0x4770);
    } else {
        printf("get_unlock_allowed pattern not found!\n");
    }

    // Skip the orange state warning and the 5 second delay that comes with
    // it. The branch for boot state 2 (orange) is NOP'ed, so the function
    // falls through to the return path.
    addr = SEARCH_PATTERN(LK_START, LK_END, 0x2B02, 0xD00A, 0x2B03);
    if (addr) {
        printf("Found orange state warning at 0x%08X\n", addr + 2);
        NOP(addr + 2, 1);
    } else {
        printf("orange state warning pattern not found!\n");
    }

    // The long-press key combo only selects fastboot (bootmode 99) when the
    // seccfg lock state reads as unlocked; otherwise it falls back to
    // recovery. NOOP that check so the fastboot combo always works,
    // independently of the real lock state or the bldr_spoof setting.
    addr = SEARCH_PATTERN(LK_START, LK_END, 0x9B01, 0xB93B, 0x2363, 0x602B);
    if (addr) {
        printf("Found fastboot combo lock check at 0x%08X\n", addr + 2);
        NOP(addr + 2, 1);
    } else {
        printf("fastboot combo lock check pattern not found!\n");
    }

    // The volume-key combos take their own branches (key codes 0xc and 0xd)
    // that unconditionally set bootmode 2 (recovery). Remap both to 99
    // (fastboot) so the volume combos always land in fastboot.
    addr = SEARCH_PATTERN(LK_START, LK_END, 0x4B54, 0x2202, 0x4630, 0x210D);
    if (addr) {
        printf("Found recovery combo (0xd) at 0x%08X\n", addr + 2);
        PATCH_MEM(addr + 2, 0x2263);
    } else {
        printf("recovery combo (0xd) pattern not found!\n");
    }

    addr = SEARCH_PATTERN(LK_START, LK_END, 0x4B52, 0x2202, 0x4628, 0x210C);
    if (addr) {
        printf("Found recovery combo (0xc) at 0x%08X\n", addr + 2);
        PATCH_MEM(addr + 2, 0x2263);
    } else {
        printf("recovery combo (0xc) pattern not found!\n");
    }

    // Generic recovery fallback: reached when the latched key code is 2.
    // Set bootmode 99 (fastboot) instead of 2 (recovery).
    addr = SEARCH_PATTERN(LK_START, LK_END, 0xD05D, 0x2302, 0x602B, 0xE7C2);
    if (addr) {
        printf("Found generic recovery fallback at 0x%08X\n", addr + 2);
        PATCH_MEM(addr + 2, 0x2363);
    } else {
        printf("generic recovery fallback pattern not found!\n");
    }

    // OPPO's boot-mode fixup runs before LK's key handling and copies the
    // Preloader-selected mode into LK's global. If that mode is 2 (recovery)
    // it returns immediately, skipping every key branch. Turn the recovery
    // store into fastboot (99).
    addr = SEARCH_PATTERN(LK_START, LK_END, 0x4B08, 0x2202, 0x2001, 0xF85A);
    if (addr) {
        printf("Found OPPO recovery fixup at 0x%08X\n", addr + 2);
        PATCH_MEM(addr + 2, 0x2263);
    } else {
        printf("OPPO recovery fixup pattern not found!\n");
    }
}

void board_late_init(void) {
    printf("Entering late init for OPPO Reno 5 Pro 5G (CPH2201)\n");

    int spoofing = is_spoofing_enabled();
    fastboot_publish("is-spoofing", spoofing ? "1" : "0");

    if (!spoofing) {
        printf("Bootloader lock status spoofing disabled.\n");
        return;
    }

    printf("Bootloader lock status spoofing enabled, applying patches.\n");
    apply_lock_spoof();
}
