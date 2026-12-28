#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Enable the Web-managed FTP server on a ZTE G7611AV2/G7611V2 (firmware V3.0.6P2T2)
through the admin Web UI.

The pon_app_ftp_t.gch form posts its fields encrypted with a per-session
RSA/AES envelope:
    IF_ENCODE     = base64(RSA_PKCS1v15("key+iv"))
    IF_ENCODEPARAM= base64(AES-256-CBC(SHA256(key) as key, SHA256(iv)[:16] as iv,
                                       zero-padded "k=v&k=v..."))
The page carries `var session_token = "..."`; it is sent back as _SESSION_TOKEN.

Usage:
    python web_ftp_enable.py --host 192.168.1.1 \
        --admin-user CMCCAdmin --admin-pass 'aDm8H%MdA' \
        --ftp-user useradmin --ftp-pass 'FtpTest12345' \
        --pubkey data/pubkey.pem
"""
import argparse
import base64
import hashlib
import http.cookiejar
import os
import random
import re
import urllib.parse
import urllib.request

from Crypto.Cipher import AES, PKCS1_v1_5
from Crypto.PublicKey import RSA


def aes_zero(aes_key, aes_iv, text):
    b = text.encode()
    b += b'\x00' * ((-len(b)) % 16)
    return base64.b64encode(AES.new(aes_key, AES.MODE_CBC, aes_iv).encrypt(b)).decode()


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--host', default='192.168.1.1')
    ap.add_argument('--admin-user', default='CMCCAdmin')
    ap.add_argument('--admin-pass', required=True)
    ap.add_argument('--ftp-user', default='useradmin')
    ap.add_argument('--ftp-pass', required=True)
    ap.add_argument('--pubkey', default=os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data', 'pubkey.pem'),
        help='RSA public key extracted from the Web UI JS (default data/pubkey.pem)')
    ap.add_argument('--out', default='out')
    args = ap.parse_args()

    base = 'http://' + args.host
    cj = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    op.addheaders = [('User-Agent', 'Mozilla/5.0')]

    html = op.open(base + '/', timeout=8).read().decode('utf-8', 'replace')
    m1 = re.search(r'Frm_Logintoken"\)\.value\s*=\s*"([^"]*)"', html)
    m2 = re.search(r'Frm_Loginchecktoken"\)\.value\s*=\s*"([^"]*)"', html)
    if not (m1 and m2):
        raise SystemExit('login token not found on /')
    mono, chk = m1.group(1), m2.group(1)
    rnd = str(random.randint(10000, 99999))
    data = urllib.parse.urlencode({
        'Frm_Logintoken': mono,
        'Frm_Loginchecktoken': chk,
        'Right': '',
        'Username': args.admin_user,
        'UserRandomNum': rnd,
        'Password': hashlib.sha256((args.admin_pass + rnd).encode()).hexdigest(),
        'action': 'login',
    }).encode()
    op.open(base + '/', data=data, timeout=8)

    ref = {'Referer': base + '/start.ghtml'}
    page_url = base + '/getpage.gch?pid=1002&nextpage=pon_app_ftp_t.gch'
    page = op.open(urllib.request.Request(page_url, headers=ref), timeout=8).read().decode('utf-8', 'replace')
    tok = re.search(r'var session_token\s*=\s*"([^"]+)"', page)
    if not tok:
        raise SystemExit('session_token not found (login failed?)')
    tok = tok.group(1)
    print('session_token', tok)

    key_rsa = RSA.import_key(open(args.pubkey, 'rb').read())
    key = str(random.randint(10 ** 15, 10 ** 16 - 1))
    iv = str(random.randint(10 ** 15, 10 ** 16 - 1))
    enc_key = PKCS1_v1_5.new(key_rsa).encrypt((key + '+' + iv).encode())
    if_encode = base64.b64encode(enc_key).decode()
    aes_key = hashlib.sha256(key.encode()).digest()
    aes_iv = hashlib.sha256(iv.encode()).digest()[:16]

    params = [
        ('IF_ACTION', 'server_apply'), ('IF_ERRORSTR', 'SUCC'), ('IF_ERRORPARAM', 'SUCC'),
        ('IF_ERRORTYPE', '-1'), ('IF_INDEX', 'NULL'), ('IF_INSTNUM', ''),
        ('FtpEnable', '1'), ('ServerPort', '21'), ('WanIfEnable', 'NULL'), ('FtpAnon', '0'),
    ]
    params += [('WanID%d' % i, 'NULL') for i in range(8)]
    params += [
        ('ViewName', 'NULL'), ('Username', args.ftp_user),
        ('Password', aes_zero(aes_key, aes_iv, args.ftp_pass)),
        ('Location', 'NULL'), ('UserRight', 'NULL'),
        ('ServerUrlClient', ''), ('ServerPortClient', '0'), ('UserNameClient', ''),
        ('UserPassClient', ''), ('DownloadFilePathClient', ''), ('SaveAsPathClient', ''),
        ('DownloadStateClient', '0'), ('DownloadCtlClient', '0'), ('DownFlag', ''),
        ('_SESSION_TOKEN', tok),
    ]
    q = lambda s: urllib.parse.quote(s, safe="-_.!~*'()")
    if_encodeparam = aes_zero(aes_key, aes_iv, '&'.join(k + '=' + q(v) for k, v in params))
    body = urllib.parse.urlencode({'IF_ENCODE': if_encode, 'IF_ENCODEPARAM': if_encodeparam}).encode()
    r2 = op.open(urllib.request.Request(
        page_url, data=body,
        headers={**ref, 'Content-Type': 'application/x-www-form-urlencoded'}), timeout=10)
    resp = r2.read().decode('utf-8', 'replace')
    print('POST status', r2.status, 'len', len(resp))
    os.makedirs(args.out, exist_ok=True)
    open(os.path.join(args.out, 'ftp_enable_resp.html'), 'w', encoding='utf-8').write(resp)

    p3 = op.open(urllib.request.Request(page_url, headers=ref), timeout=8).read().decode('utf-8', 'replace')
    for kw in ['FtpEnable', 'FtpAnon', 'Username', 'Password', 'UserRight', 'Location']:
        for mm in re.finditer(r"Transfer_meaning\('" + kw + r"',\s*'([^']*)'\)", p3):
            print('STATE', kw, repr(mm.group(1)))


if __name__ == '__main__':
    main()
