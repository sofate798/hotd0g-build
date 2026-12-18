#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""校验产出的 dylib：架构、必需符号、依赖框架。"""
import struct, sys, os

def main(path):
    data = open(path, 'rb').read()
    ok = True

    magic = struct.unpack_from('<I', data, 0)[0]
    if magic != 0xfeedfacf:
        print('FAIL: not 64-bit Mach-O')
        return 1

    cputype, cpusub, ftype, ncmds, sizeofcmds, flags = struct.unpack_from('<IIIIII', data, 4)
    arch = {0x0100000c: 'arm64', 0x0100000d: 'arm64e'}.get(cputype, hex(cputype))
    print('arch=%s filetype=%d ncmds=%d size=%d' % (arch, ftype, ncmds, len(data)))

    if cputype not in (0x0100000c, 0x0100000d):
        print('FAIL: not arm64/arm64e (got %s)' % arch)
        ok = False

    # MH_DYLIB = 6
    if ftype != 6:
        print('FAIL: filetype=%d, expected 6 (MH_DYLIB)' % ftype)
        ok = False

    p = 32
    dylibs = []
    has_cs = False
    for _ in range(ncmds):
        cmd, sz = struct.unpack_from('<II', data, p)
        if cmd in (0xc, 0x80000018, 0x1f, 0x80000023, 0xd):
            noff = struct.unpack_from('<I', data, p + 8)[0]
            nm = data[p + noff:p + sz].split(b'\x00')[0].decode('latin1')
            dylibs.append(nm)
        if cmd == 0x1d:
            has_cs = True
        p += sz

    print('dylibs:')
    for d in dylibs:
        print('   ', d)

    if not any('Foundation' in d for d in dylibs):
        print('FAIL: Foundation not linked')
        ok = False
    if not any('FileProvider' in d for d in dylibs):
        print('FAIL: FileProvider not linked')
        ok = False
    if not any('WebKit' in d for d in dylibs):
        print('WARN: WebKit not linked (bridge 需要它)')

    # 检查必需导出符号（hd_ 前缀）
    need = [b'hd_connect', b'hd_grant', b'hd_status', b'hd_list', b'hd_read',
            b'hd_identity', b'hd_photos_grant', b'hd_fid_grant', b'hd_set_logger',
            b'hd_bridge_install', b'hd_bridge_dispatch']
    text = data
    for n in need:
        if n not in text:
            print('FAIL: symbol %s missing' % n.decode())
            ok = False

    print('LC_CODE_SIGNATURE present:', has_cs)

    if ok:
        print('RESULT: OK')
    else:
        print('RESULT: FAILED')
    return 0 if ok else 1

if __name__ == '__main__':
    sys.exit(main(sys.argv[1]))
