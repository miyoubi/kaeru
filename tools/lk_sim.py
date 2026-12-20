#!/usr/bin/env python3
"""
Assembly-level LK simulator for the OPPO MT6885 (CPH2201/PDSM00) kaeru port.

Runs the real patched LK bytes under Unicorn (ARMv7 Thumb), intercepts the LK
services kaeru calls, and asserts that board_early_init applies every expected
binary patch. No device required.

Usage:
    python3 tools/lk_sim.py <lk_partition.bin>

<lk_partition.bin> is the raw data of the 'lk' partition from a patched image
(MTK header + LK + certs), i.e. lk.bin minus nothing - the 5 MB container's
first sub-partition payload. Extract it with:
    PYTHONPATH=liblk python3 -c "from liblk.image import LkImage; \\
        open('lk_part.bin','wb').write(LkImage('patched.bin').partitions['lk'].data)"

Requires: unicorn
"""
import struct
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_LITTLE_ENDIAN, UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
    UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11, UC_ARM_REG_R12,
    UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
)

LK_BASE = 0x4C400000
LK_MAP_SIZE = 0x290000          # image + BSS (BSS ends at 0x4C686E1C)
PAYLOAD = 0x4C54F0B4           # kaeru injection point (old BSS start)
STACK = 0x60000000
SENTINEL = 0xDEAD0000

# LK services kaeru calls, with the stub behaviour used here.
SERVICES = {
    0x4C42EF80: ('fastboot_register', 'skip'),
    0x4C42EFBC: ('fastboot_publish', 'skip'),
    0x4C444E9C: ('dprintf', 'skip'),
    0x4C444834: ('video_printf', 'skip'),
    0x4C468B30: ('timer', 'zero'),
    0x4C468BD4: ('mdelay', 'skip'),
    0x4C405890: ('mtk_detect_key', 'zero'),
    0x4C46078C: ('get_env', 'zero'),
    0x4C4609A4: ('set_env', 'zero'),
    0x4C46168C: ('partition_read', 'zero'),
    0x4C45916C: ('lk_log_store', 'skip'),
    0x4C4039F0: ('platform_init', 'stop'),
    0x4C42B37C: ('app', 'stop'),
}

def main():
    path = sys.argv[1] if len(sys.argv) > 1 else 'lk_part.bin'
    lk = open(path, 'rb').read()

    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_LITTLE_ENDIAN)
    mu.mem_map(LK_BASE, LK_MAP_SIZE)          # RWX: payload executes from BSS
    mu.mem_map(STACK, 0x100000)
    mu.mem_map(SENTINEL & ~0xFFF, 0x1000)
    mu.mem_map(0x11002000, 0x1000)            # UART: status reads as "ready"
    mu.mem_write(0x11002000, b'\xff' * 0x1000)
    mu.mem_map(0x10007000, 0x1000)            # WDT
    mu.mem_map(0x10010000, 0x1000)            # GPIO
    mu.mem_write(LK_BASE, lk)
    mu.reg_write(UC_ARM_REG_SP, STACK + 0x80000)
    mu.reg_write(UC_ARM_REG_LR, SENTINEL | 1)
    mu.reg_write(UC_ARM_REG_PC, PAYLOAD | 1)

    calls = {}

    def on_code(mu, address, size, ud):
        addr = address & ~1
        svc = SERVICES.get(addr)
        if not svc:
            return
        name, behavior = svc
        calls[name] = calls.get(name, 0) + 1
        if behavior == 'stop':
            mu.emu_stop()
            return
        if behavior == 'zero':
            mu.reg_write(UC_ARM_REG_R0, 0)
        mu.reg_write(UC_ARM_REG_PC, mu.reg_read(UC_ARM_REG_LR))

    mu.hook_add(UC_HOOK_CODE, on_code)

    print('executing kaeru from 0x%X ...' % PAYLOAD)
    try:
        mu.emu_start(PAYLOAD | 1, SENTINEL, count=20_000_000)
    except Exception as e:
        pc = mu.reg_read(UC_ARM_REG_PC)
        print('EMULATION FAILED:', type(e).__name__, e, 'PC=0x%x' % pc)
        names = ['R0','R1','R2','R3','R4','R5','R6','R7','R8','R9','R10','R11','R12','SP','LR']
        regs = [UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_R4,UC_ARM_REG_R5,
                UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11,
                UC_ARM_REG_R12,UC_ARM_REG_SP,UC_ARM_REG_LR]
        for n, r in zip(names, regs):
            print('  %s=0x%x' % (n, mu.reg_read(r)))
        try:
            from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
            md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
            for ins in md.disasm(bytes(mu.mem_read(pc & ~1, 8)), pc & ~1):
                print('  ', hex(ins.address), ins.mnemonic, ins.op_str)
                break
        except Exception:
            pass
        return 1

    print('service calls:', ', '.join('%s x%d' % (k, v) for k, v in calls.items()))

    mem = lambda a, n: bytes(mu.mem_read(a, n))
    checks = [
        ('fastboot_unlock_verify -> return 0', 0x4C47D678, bytes.fromhex('00207047')),
        ('get_unlock_allowed -> *out=1; ret 0', 0x4C43DE6C, bytes.fromhex('0121016000207047')),
        ('orange warning branch NOP', 0x4C458800, bytes.fromhex('00bf')),
        ('seccfg gate helper -> return 1', 0x4C484180, bytes.fromhex('01207047')),
    ]

    failures = 0
    for name, addr, expected in checks:
        got = mem(addr, len(expected))
        ok = got == expected
        print('%s %-38s @0x%08X got=%s' % ('OK  ' if ok else 'FAIL', name, addr, got.hex()))
        failures += 0 if ok else 1

    # BL redirections: decode target and check it lands in the payload.
    def bl_target(addr):
        hi, lo = struct.unpack('<HH', mem(addr, 4))
        S = (hi >> 10) & 1
        imm10 = hi & 0x3FF
        J1 = (lo >> 13) & 1
        J2 = (lo >> 11) & 1
        imm11 = lo & 0x7FF
        I1 = (~(J1 ^ S)) & 1
        I2 = (~(J2 ^ S)) & 1
        v = (S << 24) | (I1 << 23) | (I2 << 22) | (imm10 << 12) | (imm11 << 1)
        if S:
            v -= 1 << 25
        return addr + 4 + v

    for name, site in [('OPPO fixup hook', 0x4C40485E), ('app() hook', 0x4C429D10),
                       ('storage loader #1', 0x4C42E250), ('storage loader #2', 0x4C42E37C),
                       ('storage loader #3', 0x4C42E3CC)]:
        tgt = bl_target(site)
        ok = PAYLOAD <= tgt < PAYLOAD + 0x10000
        print('%s %-38s @0x%08X -> 0x%08X' % ('OK  ' if ok else 'FAIL', name, site, tgt))
        failures += 0 if ok else 1

    print('SIM RESULT:', 'PASS' if failures == 0 else 'FAIL (%d)' % failures)
    return 0 if failures == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
