#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Log in to the ZTE G7611AV2/G7611V2 Web UI as an ordinary user and dump pages.

Pages are served through /template.gch?pid=1002&nextpage=<page>; a Referer
header is required, direct /<page> requests return 404.

Usage:
    python web_user_pages.py --host 192.168.1.1 --user user --pass 'X22fK%e5'
"""
import argparse
import hashlib
import http.cookiejar
import os
import random
import re
import urllib.error
import urllib.parse
import urllib.request

PAGES = ['status_dev_info_t.gch', 'manager_user_conf_t.gch', 'manager_aduser_conf_t.gch',
         'commontest_t.gch', 'commontest_gch.gch', 'user_info_gch.gch',
         'status_wan_info_t.gch', 'security_parent_ctl_t.gch', 'net_wlan_basic_t.gch']


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--host', default='192.168.1.1')
    ap.add_argument('--user', default='user')
    ap.add_argument('--pass', dest='password', required=True)
    ap.add_argument('--pages', default=','.join(PAGES))
    ap.add_argument('--out', default='out/user_pages')
    args = ap.parse_args()

    base = 'http://' + args.host
    os.makedirs(args.out, exist_ok=True)
    cj = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    op.addheaders = [('User-Agent', 'Mozilla/5.0')]

    html = op.open(base + '/', timeout=8).read().decode('utf-8', 'replace')
    m1 = re.search(r'Frm_Logintoken"\)\.value\s*=\s*"([^"]*)"', html)
    m2 = re.search(r'Frm_Loginchecktoken"\)\.value\s*=\s*"([^"]*)"', html)
    if not (m1 and m2):
        raise SystemExit('login token not found on /')
    rnd = str(random.randint(10000000, 99999999))
    pwh = hashlib.sha256((args.password + rnd).encode()).hexdigest()
    data = urllib.parse.urlencode({
        'Frm_Logintoken': m1.group(1), 'Frm_Loginchecktoken': m2.group(1),
        'Right': '', 'Username': args.user, 'UserRandomNum': rnd,
        'Password': pwh, 'action': 'login'}).encode()
    r = op.open(base + '/', data=data, timeout=8)
    body = r.read().decode('utf-8', 'replace')
    print('LOGIN', args.user, 'url', r.url, 'len', len(body),
          'cookies', [c.name for c in cj])
    open(os.path.join(args.out, 'after_login.html'), 'w', encoding='utf-8').write(body)

    ref = {'Referer': base + '/template.gch?pid=1002&nextpage=status_dev_info_t.gch'}
    for p in [x.strip() for x in args.pages.split(',') if x.strip()]:
        url = base + '/template.gch?pid=1002&nextpage=' + p
        try:
            r = op.open(urllib.request.Request(url, headers=ref), timeout=10)
            st, b = r.status, r.read().decode('utf-8', 'replace')
        except urllib.error.HTTPError as e:
            st, b = e.code, e.read().decode('utf-8', 'replace')
        fn = os.path.join(args.out, p.replace('/', '_') + '.html')
        open(fn, 'w', encoding='utf-8').write(b)
        marks = [kw for kw in ['CMCCAdmin', 'aDm8H', 'USERINFO_PARA', 'Frm_Password',
                               'OriginPwd', '404 Not Found', '400 Bad Request',
                               'login_chgpwd', 'errmsg', 'IF_ERRORSTR'] if kw in b]
        print('PAGE', p, st, len(b), marks)


if __name__ == '__main__':
    main()
