//
// SPDX-FileCopyrightText: 2026 SubQ
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include <board_ops.h>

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
}

void board_late_init(void) {
    printf("Entering late init for OPPO Reno 5 Pro 5G (CPH2201)\n");
}
