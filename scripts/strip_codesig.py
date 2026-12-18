#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""删除 Mach-O 的 LC_CODE_SIGNATURE（总是最后一条），并截掉尾部签名数据。

用途：让产物能被第三方签名工具重新签名。ad-hoc 签名块不匹配时重签易失败。
"""
import struct, sys, os

LC_CODE_SIGNATURE = 0x1d

def main(path):
    data = bytearray(open(path, 'rb').read())

    if struct.unpack_from('<I', data, 0)[0] != 0xfeedfacf:
        print('not a 64-bit Mach-O, skip')
        return 0

    ncmds, sizeofcmds = struct.unpack_from('<II', data, 16)
    p = 32
    cs_pos = None
    cs_size = 0
    cs_idx = -1
    cs_dataoff = 0
    cs_datasize = 0

    for i in range(ncmds):
        cmd, sz = struct.unpack_from('<II', data, p)
        if cmd == LC_CODE_SIGNATURE:
            cs_pos, cs_size, cs_idx = p, sz, i
            cs_dataoff, cs_datasize = struct.unpack_from('<II', data, p + 8)
        p += sz

    if cs_pos is None:
        print('no LC_CODE_SIGNATURE, nothing to strip')
        return 0

    if cs_idx != ncmds - 1:
        print('WARN: LC_CODE_SIGNATURE not last (idx=%d/%d), skip strip' % (cs_idx, ncmds))
        return 0

    # 截掉尾部签名数据（若在文件末尾）
    if cs_dataoff and cs_datasize and cs_dataoff + cs_datasize == len(data):
        del data[cs_dataoff:]
        print('truncated signature blob at 0x%x (%d bytes)' % (cs_dataoff, cs_datasize))

    # 清空命令区并改头
    data[cs_pos:cs_pos + cs_size] = b'\x00' * cs_size
    struct.pack_into('<I', data, 16, ncmds - 1)
    struct.pack_into('<I', data, 20, sizeofcmds - cs_size)

    open(path, 'wb').write(bytes(data))
    print('stripped: ncmds %d->%d, sizeofcmds 0x%x->0x%x, size=%d'
          % (ncmds, ncmds - 1, sizeofcmds, sizeofcmds - cs_size, len(data)))
    return 0

if __name__ == '__main__':
    sys.exit(main(sys.argv[1]))
