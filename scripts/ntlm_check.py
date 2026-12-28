#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Compute the NT hash (MD4 of UTF-16LE) of a password, as used by Samba.

Usage:
    python ntlm_check.py 'FtpTest12345'
"""
import argparse
import hashlib

try:
    from Crypto.Hash import MD4
except ImportError as e:
    raise SystemExit('pycryptodome is required: pip install pycryptodome (%s)' % e)


def nt_hash(pw):
    h = MD4.new()
    h.update(pw.encode('utf-16le'))
    return h.hexdigest().upper()


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('password', help='plaintext password to hash')
    args = ap.parse_args()
    print(nt_hash(args.password))


if __name__ == '__main__':
    main()
