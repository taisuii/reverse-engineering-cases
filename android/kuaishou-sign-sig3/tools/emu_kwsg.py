#!/usr/bin/env python3
"""Unicorn ARM64 emulator for libkwsgmain.so hash/cipher functions."""
import os, struct, sys
from unicorn import *
from unicorn.arm64_const import *
from elftools.elf.elffile import ELFFile

SO = os.environ.get("KWSG_SO") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "libkwsgmain.so")
BASE = 0x10000000
STACK = 0x30000000
STACK_SIZE = 0x200000
HEAP = 0x31000000
HEAP_SIZE = 0x400000
TLS = 0x40000000
SENTINEL = 0x50000000
STUB = 0x60000000
FAKE = 0x70000000

class Emu:
    def __init__(self):
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.uc.mem_map(BASE, 0x80000)
        self.uc.mem_map(STACK, STACK_SIZE)
        self.uc.mem_map(HEAP, HEAP_SIZE)
        self.uc.mem_map(TLS, 0x10000)
        self.uc.mem_map(SENTINEL, 0x1000)
        self.uc.mem_map(STUB, 0x10000)
        self.uc.mem_map(FAKE, 0x10000)
        self.heap_ptr = HEAP
        self.stubs = {}
        self._load()
        self.uc.mem_write(SENTINEL, b"\x00\x00\x00\x14")  # b .
        self.uc.reg_write(UC_ARM64_REG_TPIDR_EL0, TLS)
        self.uc.mem_write(TLS + 0x28, struct.pack("<Q", 0x12345678))
        self.uc.hook_add(UC_HOOK_CODE, self._hook_code, begin=STUB, end=STUB + 0x10000)
        self.uc.hook_add(UC_HOOK_CODE, self._hook_code, begin=SENTINEL, end=SENTINEL + 4)

    def _load(self):
        f = open(SO, "rb")
        elf = ELFFile(f)
        for seg in elf.iter_segments():
            if seg['p_type'] == 'PT_LOAD':
                data = seg.data()
                self.uc.mem_write(BASE + seg['p_vaddr'], data)
        # relocations
        dynsym = elf.get_section_by_name('.dynsym')
        for secname in ('.rela.dyn', '.rela.plt'):
            sec = elf.get_section_by_name(secname)
            if not sec:
                continue
            for r in sec.iter_relocations():
                off = r['r_offset']
                typ = r['r_info_type']
                if typ == 1027:  # RELATIVE
                    self.uc.mem_write(BASE + off, struct.pack("<Q", BASE + r['r_addend']))
                elif typ == 257:  # ABS64
                    sym = dynsym.get_symbol(r['r_info_sym'])
                    self.uc.mem_write(BASE + off, struct.pack("<Q", self._stub(sym.name)))
                elif typ in (1025, 1026):  # GLOB_DAT / JUMP_SLOT
                    sym = dynsym.get_symbol(r['r_info_sym'])
                    self.uc.mem_write(BASE + off, struct.pack("<Q", self._stub(sym.name)))

    def _stub(self, name):
        if name in self.stubs:
            return self.stubs[name]
        addr = STUB + 8 * len(self.stubs)
        self.stubs[name] = addr
        return addr

    def _hook_code(self, uc, address, size, user_data):
        if address == SENTINEL:
            uc.emu_stop()
            return
        if STUB <= address < STUB + 0x10000:
            name = [k for k, v in self.stubs.items() if v == address]
            name = name[0] if name else "?"
            x0 = uc.reg_read(UC_ARM64_REG_X0); x1 = uc.reg_read(UC_ARM64_REG_X1)
            x2 = uc.reg_read(UC_ARM64_REG_X2); x3 = uc.reg_read(UC_ARM64_REG_X3)
            if name in ("memcpy", "memmove"):
                data = uc.mem_read(x1, x2)
                uc.mem_write(x0, bytes(data))
                uc.reg_write(UC_ARM64_REG_X0, x0)
            elif name == "memset":
                uc.mem_write(x0, bytes([x1 & 0xff]) * x2)
                uc.reg_write(UC_ARM64_REG_X0, x0)
            elif name == "malloc":
                p = (self.heap_ptr + 0xf) & ~0xf
                self.heap_ptr = p + max(x0, 16) + 16
                uc.reg_write(UC_ARM64_REG_X0, p)
            elif name == "calloc":
                p = (self.heap_ptr + 0xf) & ~0xf
                self.heap_ptr = p + x0 * x1 + 16
                uc.mem_write(p, b"\x00" * (x0 * x1))
                uc.reg_write(UC_ARM64_REG_X0, p)
            elif name == "free":
                pass
            elif name == "strlen":
                n = 0
                while uc.mem_read(x0 + n, 1)[0] != 0:
                    n += 1
                uc.reg_write(UC_ARM64_REG_X0, n)
            elif name in ("__stack_chk_fail", "abort"):
                print("[stub] %s called!" % name)
                uc.emu_stop()
                return
            elif name == "gettimeofday":
                uc.mem_write(x0, struct.pack("<QQ", 1797851246, 0))
                uc.reg_write(UC_ARM64_REG_X0, 0)
            elif name == "clock_gettime":
                uc.mem_write(x1, struct.pack("<QQ", 1797851246, 0))
                uc.reg_write(UC_ARM64_REG_X0, 0)
            elif name == "time":
                uc.reg_write(UC_ARM64_REG_X0, 1797851246)
            elif name == "srand":
                pass
            elif name == "rand":
                uc.reg_write(UC_ARM64_REG_X0, 0x397c789d)
            elif name == "getpid":
                uc.reg_write(UC_ARM64_REG_X0, 23470)
            elif name == "pthread_self":
                uc.reg_write(UC_ARM64_REG_X0, 1)
            elif name == "__cxa_guard_acquire":
                uc.reg_write(UC_ARM64_REG_X0, 1)
            elif name == "__cxa_guard_release":
                pass
            else:
                print("[stub] unhandled import %s x0=%x x1=%x x2=%x" % (name, x0, x1, x2))
                uc.emu_stop()
                return
            lr = uc.reg_read(UC_ARM64_REG_LR)
            uc.reg_write(UC_ARM64_REG_PC, lr)

    def alloc(self, data: bytes, addr=None):
        if addr is None:
            addr = (self.heap_ptr + 0xf) & ~0xf
            self.heap_ptr = addr + len(data) + 16
        self.uc.mem_write(addr, data)
        return addr

    def call(self, fn, args, timeout=1000000):
        uc = self.uc
        uc.reg_write(UC_ARM64_REG_SP, STACK + STACK_SIZE - 0x1000)
        uc.reg_write(UC_ARM64_REG_LR, SENTINEL)
        for i, a in enumerate(args):
            uc.reg_write([UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
                          UC_ARM64_REG_X3, UC_ARM64_REG_X4, UC_ARM64_REG_X5,
                          UC_ARM64_REG_X6, UC_ARM64_REG_X7][i], a)
        try:
            uc.emu_start(BASE + fn, SENTINEL, timeout=timeout)
        except UcError as e:
            print("UcError", e, "pc=%x" % uc.reg_read(UC_ARM64_REG_PC))
            raise
        return uc.reg_read(UC_ARM64_REG_X0)


def setup_config(emu):
    uc = emu.uc
    # opaque predicate globals = 0
    uc.mem_write(BASE + 0x72c40, struct.pack("<II", 0, 0))
    # config guard: already initialized
    uc.mem_write(BASE + 0x72808, struct.pack("<B", 1))
    cfg = BASE + 0x727a0
    fakeA = FAKE + 0x1000
    uc.mem_write(cfg + 8, struct.pack("<Q", fakeA))
    uc.mem_write(fakeA + 8, struct.pack("<Q", 1))
    return cfg


if __name__ == "__main__":
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
    import kuaishou_sig3
    e = Emu()
    print("stubs:", {k: hex(v) for k, v in list(e.stubs.items())[:10]})
    cfg = setup_config(e)
    _, _, b5, b6 = kuaishou_sig3._tables()
    a5 = e.alloc(b5)
    a6 = e.alloc(b6)
    for s in [b"a", b"abc", b"/rest/n/feed/photo/infod61fcc2457f262ce857c95a15d452067"]:
        data = e.alloc(s)
        out = e.alloc(b"\x00" * 32)
        e.call(0x218d0, [cfg, out, data, len(s), a5, a6])
        print(repr(s[:20]), e.uc.mem_read(out, 32).hex())
