import zipfile, struct, plistlib, sys
ipa = r"I:\收藏的源码\合集\青鸟_可部署整理版_20261217\qingniao_kxwg1_ios26_fix12_20261219.ipa"
z = zipfile.ZipFile(ipa)
names = z.namelist()
app = [n for n in names if n.startswith("Payload/") and n.count("/")==2 and n.endswith("/")][0]
info = plistlib.loads(z.read(app+"Info.plist"))
exe = info["CFBundleExecutable"]
print("bundle id:", info.get("CFBundleIdentifier"), " exe:", exe, " minOS:", info.get("MinimumOSVersion"))
data = z.read(app+exe)
print("exe size:", len(data))
magic, cputype, cpusub, ft, ncmds, sizeofcmds = struct.unpack_from("<IiiIII", data, 0)
print("magic=%08x cputype=%08x filetype=%d ncmds=%d sizeofcmds=%d" % (magic, cputype&0xffffffff, ft, ncmds, sizeofcmds))
off = 32
cmds=[]
for i in range(ncmds):
    cmd, cmdsize = struct.unpack_from("<II", data, off)
    cmds.append((cmd, cmdsize, off))
    off += cmdsize
end_cmds = off
print("load cmds end at", end_cmds, "header total", 32+sizeofcmds)
for cmd, cmdsize, o in cmds:
    nm = {0x19:"LC_SEGMENT_64",0x1d:"LC_CODE_SIGNATURE",0xc:"LC_LOAD_DYLIB",0xd:"LC_ID_DYLIB",0x1b:"LC_UUID",0x32:"LC_BUILD_VERSION",0x2:"LC_SYMTAB",0xb:"LC_DYSYMTAB",0x22:"LC_DYLD_INFO_ONLY",0x26:"LC_FUNCTION_STARTS",0x29:"LC_DATA_IN_CODE",0x28:"LC_MAIN",0x21:"LC_ENCRYPTION_INFO_64",0x1c:"LC_SEGMENT_SPLIT_INFO",0x80000033:"LC_LINKER_OPTIMIZATION_HINT",0x33:"LC_VERSION_MIN_IPHONEOS"}.get(cmd, hex(cmd))
    extra=""
    if cmd==0x19:
        segname = data[o+8:o+24].rstrip(b"\0").decode()
        vmaddr,vmsize,fileoff,filesize = struct.unpack_from("<QQQQ", data, o+24)
        extra = "%s fileoff=%d filesize=%d vmaddr=%x" % (segname, fileoff, filesize, vmaddr)
    if cmd==0x1d:
        dataoff,datasize = struct.unpack_from("<II", data, o+8)
        extra = "dataoff=%d datasize=%d" % (dataoff, datasize)
    if cmd==0xc:
        noff = struct.unpack_from("<I", data, o+8)[0]
        s = data[o+noff:data.index(b"\0", o+noff)].decode()
        extra = s
    print("  %-24s size=%3d off=%4d %s" % (nm, cmdsize, o, extra))
# find first segment fileoff to compute padding
segs = []
for cmd,cmdsize,o in cmds:
    if cmd==0x19:
        vmaddr,vmsize,fileoff,filesize = struct.unpack_from("<QQQQ", data, o+24)
        segname = data[o+8:o+24].rstrip(b"\0").decode()
        segs.append((segname,vmaddr,vmsize,fileoff,filesize))
segs.sort(key=lambda s:s[3])
first = [s for s in segs if s[3]>0][0]
print("first non-zero fileoff segment:", first[0], "fileoff", first[3])
print("PADDING available:", first[3] - end_cmds, "bytes")
print("sections in __TEXT:")
for cmd,cmdsize,o in cmds:
    if cmd==0x19:
        segname = data[o+8:o+24].rstrip(b"\0").decode()
        nsects = struct.unpack_from("<I", data, o+64)[0]
        p = o+72
        for i in range(nsects):
            sect = data[p:p+16].rstrip(b"\0").decode()
            addr,size,offset = struct.unpack_from("<QQI", data, p+32)
            if segname=="__TEXT":
                print("   ", sect, "offset", offset, "addr", hex(addr), "size", size)
            p += 80
