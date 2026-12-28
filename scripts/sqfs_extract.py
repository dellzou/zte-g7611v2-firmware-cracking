# -*- coding: utf-8 -*-
"""Minimal SquashFS 4.0 (XZ) extractor for ZTE G7611 osgi images.
Usage: python sqfs_extract.py <image.sqfs> <outdir>
"""
import sys, os, struct, lzma, hashlib

class Meta:
    def __init__(self, buf, base, comp, end=None):
        self.buf = buf; self.base = base; self.comp = comp
        self.end = len(buf) if end is None else end
        self.cache = {}  # block_offset -> bytes
    def _block(self, off):
        if off in self.cache: return self.cache[off]
        p = self.base + off
        hdr = struct.unpack_from('<H', self.buf, p)[0]
        size = hdr & 0x7fff
        raw = self.buf[p+2:p+2+size]
        if hdr & 0x8000:
            data = raw
        else:
            data = lzma.decompress(raw, format=lzma.FORMAT_XZ)
        self.cache[off] = data
        return data
    def read(self, off, length, start=0):
        out = bytearray(); first = True
        while len(out) < length:
            if self.base + off >= self.end: break
            blk = self._block(off)
            take = blk[start:] if first else blk
            first = False
            need = length - len(out)
            out += take[:need]
            off += 2 + (struct.unpack_from('<H', self.buf, self.base+off)[0] & 0x7fff)
            start = 0
        return bytes(out)

def parse_sb(buf):
    (magic, inodes, mtime, block_size, frags, comp, block_log, flags,
     no_ids, major, minor) = struct.unpack_from('<IIIIIHHHHHH', buf, 0)
    assert magic == 0x73717368, hex(magic)
    (root, bytes_used, id_start, xattr_start, ino_start, dir_start,
     frag_start, lookup_start) = struct.unpack_from('<QQQQQQQQ', buf, 32)
    return dict(inodes=inodes, block_size=block_size, frags=frags, comp=comp,
                root=root, bytes_used=bytes_used, id_start=id_start,
                ino_start=ino_start, dir_start=dir_start, frag_start=frag_start)

INODE_TYPES = {1:'dir',2:'reg',3:'sym',4:'blk',5:'chr',6:'fifo',7:'sock',
               8:'ldir',9:'lreg',10:'lsym',11:'lblk',12:'lchr',13:'lfifo',14:'lsock'}

class Image:
    def __init__(self, path):
        self.path = path
        self.buf = open(path, 'rb').read()
        self.sb = parse_sb(self.buf)
        self.meta = Meta(self.buf, self.sb['ino_start'], self.sb['comp'], self.sb['dir_start'])
        self.dmeta = Meta(self.buf, self.sb['dir_start'], self.sb['comp'], self.sb['frag_start'])
        self.ids = self._read_ids()
        self.frags = self._read_frags()
    def _read_ids(self):
        sb = self.sb
        if sb['id_start'] >= len(self.buf): return []
        n = struct.unpack_from('<H', self.buf, 26)[0]
        ptrs = struct.unpack_from('<%dQ' % n, self.buf, sb['id_start'])
        ids = []
        for p in ptrs:
            # p is an absolute file offset to the metadata block
            hdr = struct.unpack_from('<H', self.buf, p)[0]
            size = hdr & 0x7fff
            raw = self.buf[p+2: p+2+size]
            data = raw if (hdr & 0x8000) else lzma.decompress(raw)
            for i in range(0, len(data), 4):
                ids.append(struct.unpack_from('<I', data, i)[0])
        return ids
    def _read_frags(self):
        sb = self.sb
        if sb['frag_start'] >= len(self.buf) or sb['frags'] == 0:
            return []
        # pointer table at frag_start (pointers relative to frag_start)
        nblocks = (sb['frags'] * 16 + 8191) // 8192
        ptrs = struct.unpack_from('<%dQ' % nblocks, self.buf, sb['frag_start'])
        frags = []
        for p in ptrs:
            base = p
            hdr = struct.unpack_from('<H', self.buf, base)[0]
            size = hdr & 0x7fff
            raw = self.buf[base+2:base+2+size]
            data = raw if (hdr & 0x8000) else lzma.decompress(raw)
            for i in range(0, len(data), 16):
                start, sz, _ = struct.unpack_from('<QII', data, i)
                frags.append((start, sz))
        return frags
    def inode(self, ref):
        off = ref >> 16; inner = ref & 0xffff
        hdr = self.meta.read(off, 16, inner)
        itype, mode, uidx, gidx, mtime, ino = struct.unpack('<HHHHII', hdr)
        # read a large chunk; big regular files can have thousands of block sizes
        extra = self.meta.read(off, 16 + 8192, inner+16)
        return self._inode_full(off, inner, hdr, itype, mode, uidx, gidx, mtime, ino, extra)
    def _inode_full(self, off, inner, hdr, itype, mode, uidx, gidx, mtime, ino, extra):
        p = 0
        d = dict(type=INODE_TYPES.get(itype, str(itype)), mode=mode,
                 uid=self.ids[uidx] if uidx < len(self.ids) else uidx,
                 gid=self.ids[gidx] if gidx < len(self.ids) else gidx,
                 mtime=mtime, ino=ino)
        if itype == 1:  # dir
            start, nlink, fsize, boff, parent = struct.unpack_from('<IIHHI', extra, p)
            d.update(start_block=start, nlink=nlink, file_size=fsize,
                     offset=boff, parent=parent)
        elif itype == 8:  # ldir
            nlink, fsize, start, parent, icount, boff, xattr = struct.unpack_from('<IIIIHHI', extra, p)
            d.update(start_block=start, nlink=nlink, file_size=fsize,
                     offset=boff, parent=parent, i_count=icount)
        elif itype == 2:  # reg
            start, frag, boff, fsize = struct.unpack_from('<IIII', extra, p)
            d.update(start_block=start, frag=frag, offset=boff, file_size=fsize)
            nblk = fsize // self.sb['block_size'] if frag != 0xffffffff else (fsize + self.sb['block_size'] - 1)//self.sb['block_size']
            d['blocks'] = struct.unpack_from('<%dI' % nblk, extra, p+16)
        elif itype == 9:  # lreg
            start, fsize, sparse, nlink, frag, boff, xattr = struct.unpack_from('<QQQIIII', extra, p)
            d.update(start_block=start, frag=frag, offset=boff, file_size=fsize,
                     sparse=sparse, nlink=nlink)
            nblk = fsize // self.sb['block_size'] if frag != 0xffffffff else (fsize + self.sb['block_size'] - 1)//self.sb['block_size']
            d['blocks'] = struct.unpack_from('<%dI' % nblk, extra, p+40)
        elif itype in (3, 10):
            if itype == 3:
                nlink, tsize = struct.unpack_from('<II', extra, p)
                tstart = p+8
            else:
                nlink, tsize, xattr = struct.unpack_from('<III', extra, p)
                tstart = p+12
            d.update(nlink=nlink, target=extra[tstart:tstart+tsize].decode('utf-8', 'replace'))
        elif itype in (4, 5, 11, 12):
            dev = struct.unpack_from('<I', extra, p)[0]
            d['dev'] = dev
        return d
    def listdir(self, d):
        data = self.dmeta.read(d['start_block'], d['file_size'], d['offset'])
        entries = []
        p = 0
        while p + 12 <= len(data):
            count, start_block, inode_num = struct.unpack_from('<III', data, p)
            p += 12
            for _ in range(count + 1):
                if p + 8 > len(data): break
                off, ino_delta, etype, size = struct.unpack_from('<HHHH', data, p)
                p += 8
                name = data[p:p+size+1].decode('utf-8', 'replace')
                p += size + 1
                ref = (start_block << 16) | off
                entries.append((name, ref, ino_delta))
        return entries
    def extract(self, outdir):
        root = self.inode(self.sb['root'])
        os.makedirs(outdir, exist_ok=True)
        nfiles = ndirs = nsym = 0
        def walk(d, path):
            nonlocal nfiles, ndirs, nsym
            for name, ref, _ in self.listdir(d):
                if name in ('.', '..'): continue
                child = self.inode(ref)
                cp = os.path.join(path, name)
                if child['type'] in ('dir', 'ldir'):
                    os.makedirs(cp, exist_ok=True); ndirs += 1
                    walk(child, cp)
                elif child['type'] in ('reg', 'lreg'):
                    os.makedirs(os.path.dirname(cp), exist_ok=True)
                    data = self.read_file(child)
                    with open(cp, 'wb') as f: f.write(data)
                    nfiles += 1
                elif child['type'] in ('sym', 'lsym'):
                    nsym += 1
                    os.makedirs(os.path.dirname(cp), exist_ok=True)
                    try:
                        if os.path.lexists(cp): os.remove(cp)
                        os.symlink(child.get('target',''), cp)
                    except OSError:
                        with open(cp + '.symlink.txt', 'w', encoding='utf-8') as f:
                            f.write(child.get('target',''))
                else:
                    # device/fifo/sock: record
                    with open(os.path.join(path, '.devices.txt'), 'a', encoding='utf-8') as f:
                        f.write('%s %s mode=%o dev=%s\n' % (name, child['type'], child['mode'], child.get('dev')))
        walk(root, outdir)
        return nfiles, ndirs, nsym
    def read_file(self, d):
        bs = self.sb['block_size']; out = bytearray()
        pos = d['start_block']
        for i, v in enumerate(d.get('blocks', [])):
            sz = v & 0xffffff
            raw = self.buf[pos:pos+sz]
            pos += sz
            if v & (1 << 24):
                out += raw
            else:
                out += lzma.decompress(raw)
        fsize = d['file_size']
        if len(out) > fsize: out = out[:fsize]
        if d['frag'] != 0xffffffff and len(out) < fsize:
            start, sz = self.frags[d['frag']]
            v = struct.unpack_from('<I', self.buf, start-4)[0] if False else None
            # fragment block: data block header is u32? In squashfs v4 fragments use 4-byte block size? 
            # Actually fragment block data begins with no header; size in fragment entry.
            raw = self.buf[start:start+(sz & 0xffffff)]
            if sz & (1 << 24):
                blk = raw
            else:
                blk = lzma.decompress(raw)
            tail = blk[d['offset']:d['offset'] + (fsize - len(out))]
            out += tail
        return bytes(out[:fsize])

if __name__ == '__main__':
    img = Image(sys.argv[1]); out = sys.argv[2]
    print('sb:', img.sb)
    nf, nd, ns = img.extract(out)
    print('files=%d dirs=%d symlinks=%d' % (nf, nd, ns))
