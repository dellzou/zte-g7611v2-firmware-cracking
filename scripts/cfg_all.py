#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Decrypt the ZTE v3 default configuration containers in rootfs2.

All 39 `etc/db_default_*.xml` files share the same key derivation:
    key = sha256(b"PON_Dkey"[:31])
    iv  = sha256(b"PON_DIV"[:31])[:16]
The container is a chain of AES-256-CBC blocks, each holding a zlib stream.

Usage:
    python cfg_all.py --rootfs out/rootfs2 --out out/cfg_plain
"""
import argparse
import glob
import hashlib
import os
import struct
import sys
import zlib

from Crypto.Cipher import AES


def unpack(data, ks="PON_Dkey", ivs="PON_DIV"):
    key = hashlib.sha256(ks.encode()[:31]).digest()
    iv = hashlib.sha256(ivs.encode()[:31]).digest()[:16]
    ver = struct.unpack_from('>I', data, 4)[0]
    if ver != 3:
        return None
    off = 0x3c
    out = bytearray()
    while off < len(data):
        pl, cl, nxt = struct.unpack_from('>III', data, off)
        po = off + 12
        out += AES.new(key, AES.MODE_CBC, iv).decrypt(data[po:po + cl])[:pl]
        off = po + cl
        if nxt == 0:
            break
    d = bytes(out)
    off = 0x3c
    xml = bytearray()
    while off < len(d):
        rl, pl, nxt = struct.unpack_from('>III', d, off)
        po = off + 12
        xml += zlib.decompress(d[po:po + pl])
        off = po + pl
        if nxt == 0:
            break
    return bytes(xml)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--rootfs', default='out/rootfs2',
                    help='extracted rootfs2 directory (default out/rootfs2)')
    ap.add_argument('--out', default='out/cfg_plain',
                    help='output directory for plain XML (default out/cfg_plain)')
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    ok = 0
    fail = []
    pattern = os.path.join(args.rootfs, 'etc', 'db_default_*.xml')
    for p in glob.glob(pattern):
        b = open(p, 'rb').read()
        try:
            x = unpack(b)
            if x and x.lstrip().startswith(b'<'):
                open(os.path.join(args.out, os.path.basename(p) + '.xml'), 'wb').write(x)
                ok += 1
            else:
                fail.append(os.path.basename(p))
        except Exception as e:
            fail.append(os.path.basename(p) + ":" + str(e)[:30])
    print("decrypted ok", ok, "fail", len(fail), fail[:8])

    pats = ['telnet', 'lanusername', 'lanpasswd', 'secusername', 'secpasswd',
            'devuser', 'userpwd', 'superadmin', 'factorymode', 'ssh', 'remotemgmt']
    for p in sorted(glob.glob(os.path.join(args.out, '*.xml'))):
        t = open(p, encoding='utf-8', errors='replace').read()
        hits = []
        for ln in t.splitlines():
            ll = ln.lower()
            if any(k in ll for k in pats):
                hits.append(ln.strip()[:200])
        if hits:
            print("\n###", os.path.basename(p), len(hits))
            for h in hits[:25]:
                print("  ", h)


if __name__ == '__main__':
    main()
