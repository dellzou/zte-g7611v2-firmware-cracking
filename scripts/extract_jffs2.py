#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Extract the JFFS2 rootfs2 partition from a ZTE G7611V2 256 MB SPI-NAND dump.

The default offsets match the G7611AV2 / G7611V2 (V3.0.6P2T2) layout:
rootfs2 starts at 0x4c60000 and the partition ends at 0x71a0000.

Usage:
    python extract_jffs2.py --src mtd0-whole.bin --out out/rootfs2
"""
import argparse
import json
import os
import shutil
import stat
import struct
import zlib


def rtime_decompress(inp, destlen):
    positions = [0] * 256
    out = bytearray()
    pos = 0
    outp = 0
    while pos < len(inp) and outp < destlen:
        value = inp[pos]
        pos += 1
        backpos = positions[value]
        positions[value] = outp
        out.append(value)
        outp += 1
        if pos >= len(inp):
            break
        runlen = inp[pos]
        pos += 1
        for _ in range(runlen):
            if outp >= destlen or backpos >= len(out):
                break
            out.append(out[backpos])
            backpos += 1
            outp += 1
    return bytes(out[:destlen])


def parse_jffs2(data, start, end):
    dirents = {}
    inode_nodes = {}
    inode_meta = {}
    pos = start
    rtime_nodes = []
    ntypes = {}
    while pos < end - 12:
        magic, nt, tot, hc = struct.unpack_from('<HHII', data, pos)
        if magic != 0x1985 or tot < 12 or pos + tot > end:
            nxt = data.find(b'\x85\x19', pos + 2, end)
            if nxt < 0:
                break
            pos = nxt
            continue
        ntypes[nt] = ntypes.get(nt, 0) + 1
        if nt == 0xe001 and tot >= 40:
            pino, ver, ino, mctime = struct.unpack_from('<IIII', data, pos + 12)
            nsize, typ, unused = struct.unpack_from('<BBH', data, pos + 28)
            name = data[pos + 40:pos + 40 + nsize].decode('utf-8', 'surrogateescape')
            key = (pino, name)
            if key not in dirents or ver > dirents[key][0]:
                dirents[key] = (ver, ino, typ)
        elif nt == 0xe002 and tot >= 68:
            (ino, ver, mode, uid, gid, isize, atime, mtime, ctime,
             offset, csize, dsize) = struct.unpack_from('<IIIHHIIIIIII', data, pos + 12)
            comp, usercomp = struct.unpack_from('<BB', data, pos + 56)
            d = data[pos + 68:pos + tot]
            inode_nodes.setdefault(ino, []).append(dict(
                ver=ver, offset=offset, csize=csize, dsize=dsize, comp=comp,
                isize=isize, mode=mode, uid=uid, gid=gid, mtime=mtime,
                atime=atime, ctime=ctime, data=d))
            if ino not in inode_meta or ver >= inode_meta[ino]['ver']:
                inode_meta[ino] = dict(ver=ver, mode=mode, uid=uid, gid=gid,
                                       isize=isize, mtime=mtime, atime=atime, ctime=ctime)
            if comp == 2:
                rtime_nodes.append((ino, ver, offset, csize, dsize))
        pos += (tot + 3) & ~3
    return dirents, inode_nodes, inode_meta, ntypes, rtime_nodes


def assemble(inode_nodes, inode_meta, ino):
    meta = inode_meta[ino]
    size = meta['isize']
    out = bytearray(size)
    for nd in sorted(inode_nodes[ino], key=lambda x: x['ver']):
        comp = nd['comp']
        d = nd['data']
        off = nd['offset']
        dsize = nd['dsize']
        if comp == 0:
            buf = d[:dsize]
        elif comp == 1:
            buf = b'\x00' * dsize
        elif comp == 6:
            try:
                buf = zlib.decompress(d)
            except Exception as e:
                print("zlib fail ino", ino, "ver", nd['ver'], e)
                buf = b'\x00' * dsize
        elif comp == 2:
            buf = rtime_decompress(d, dsize)
        else:
            buf = b'\x00' * dsize
        end = min(off + len(buf), size)
        if off < size:
            out[off:end] = buf[:end - off]
    return bytes(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--src', required=True, help='mtd0 whole dump (256 MiB)')
    ap.add_argument('--start', type=lambda x: int(x, 0), default=0x4c60000,
                    help='JFFS2 start offset (default 0x4c60000)')
    ap.add_argument('--end', type=lambda x: int(x, 0), default=0x71a0000,
                    help='JFFS2 end offset (default 0x71a0000)')
    ap.add_argument('--out', default='out/rootfs2', help='output directory')
    args = ap.parse_args()

    data = open(args.src, 'rb').read()
    dirents, inode_nodes, inode_meta, ntypes, rtime_nodes = parse_jffs2(
        data, args.start, args.end)
    print("dirents", len(dirents), "inodes", len(inode_meta),
          "types", {hex(k): v for k, v in ntypes.items()}, "rtime", len(rtime_nodes))

    tree = {}
    for (pino, name), (ver, ino, typ) in dirents.items():
        if ino == 0:
            continue
        tree.setdefault(pino, []).append((name, ino, typ))

    out_root = args.out
    if os.path.exists(out_root):
        shutil.rmtree(out_root)
    os.makedirs(out_root, exist_ok=True)

    counts = {'files': 0, 'dirs': 0, 'links': 0, 'other': 0, 'bytes': 0}
    manifest = []
    symlinks = {}

    def extract(ino, path, depth=0):
        if depth > 60:
            return
        meta = inode_meta.get(ino)
        if not meta and ino == 1:
            meta = dict(mode=stat.S_IFDIR | 0o755, uid=0, gid=0,
                        mtime=0, atime=0, ctime=0, isize=0)
        if not meta:
            return
        mode = meta['mode']
        fmt = stat.S_IFMT(mode)
        if fmt == stat.S_IFDIR:
            os.makedirs(path, exist_ok=True)
            counts['dirs'] += 1
            for name, cino, typ in sorted(tree.get(ino, [])):
                if name in ('.', '..') or '/' in name:
                    continue
                extract(cino, os.path.join(path, name), depth + 1)
        elif fmt == stat.S_IFLNK:
            target = assemble(inode_nodes, inode_meta, ino).decode('utf-8', 'surrogateescape')
            rel = os.path.relpath(path, out_root)
            symlinks[rel] = target
            with open(path + '.symlink', 'w', encoding='utf-8', errors='surrogateescape') as f:
                f.write(target)
            counts['links'] += 1
        elif fmt == stat.S_IFREG:
            blob = assemble(inode_nodes, inode_meta, ino)
            with open(path, 'wb') as f:
                f.write(blob)
            counts['files'] += 1
            counts['bytes'] += len(blob)
        else:
            blob = assemble(inode_nodes, inode_meta, ino)
            with open(path + '.node', 'wb') as f:
                f.write(blob)
            counts['other'] += 1
        manifest.append(dict(path=os.path.relpath(path, out_root), ino=ino,
                             mode=oct(mode), uid=meta['uid'], gid=meta['gid'],
                             mtime=meta['mtime'], size=meta['isize']))

    extract(1, out_root)
    manifest.sort(key=lambda x: x['path'])
    parent = os.path.dirname(os.path.abspath(out_root))
    with open(os.path.join(parent, 'rootfs2_manifest.json'), 'w', encoding='utf-8') as f:
        json.dump(manifest, f, ensure_ascii=False, indent=0)
    with open(os.path.join(parent, 'rootfs2_symlinks.json'), 'w', encoding='utf-8') as f:
        json.dump(symlinks, f, ensure_ascii=False, indent=0)
    print(json.dumps(counts))
    print("symlinks", len(symlinks))
    print("top", sorted(os.listdir(out_root)))


if __name__ == '__main__':
    main()
