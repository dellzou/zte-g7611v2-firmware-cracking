#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Probe the HTTP planes exposed by the ZTE G7611AV2/G7611V2 OSGi stack.

Default ports: 8080 (appcore servlets), 5080 (HTTP proxy), 9278 (service port).
The /andlink/* and /appcore/servletPermission paths answer without a session on
firmware V3.0.6P2T2; /appcore/apiFunction/* needs Mac + SecretKey headers
(see appcore_apifunc_test.py).

Usage:
    python osgi_http_probe.py --host 192.168.1.1
"""
import argparse
import socket
import urllib.error
import urllib.request

PORTS = [8080, 5080, 9278, 80, 443, 21, 23, 445]
PATHS = [
    '/', '/andlink', '/andlink/query/gw', '/andlink/query/apdevices',
    '/andlink/control/homeWifi', '/andlink/file/log', '/andlink/file/log1',
    '/gw/query/apdevices', '/gw/control/homeWifi', '/appcore/servletPermission',
    '/switch', '/test/', '/device/plugin/report/info/',
    '/device/accelerateReport/getParam?MAC=000000000000',
]


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--host', default='192.168.1.1')
    ap.add_argument('--ports', default=','.join(map(str, PORTS)),
                    help='comma-separated TCP ports to scan')
    ap.add_argument('--timeout', type=float, default=1.5)
    ap.add_argument('--paths', default='',
                    help='comma-separated HTTP paths (default: built-in list)')
    args = ap.parse_args()

    ports = [int(x) for x in args.ports.split(',') if x.strip()]
    paths = [p for p in args.paths.split(',') if p] if args.paths else PATHS

    for p in ports:
        s = socket.socket()
        s.settimeout(args.timeout)
        try:
            s.connect((args.host, p))
            print('OPEN', p)
        except Exception as e:
            print('CLOSED', p, type(e).__name__)
        finally:
            s.close()

    for port in (8080, 5080, 9278):
        if port not in ports:
            continue
        for path in paths:
            url = 'http://%s:%d%s' % (args.host, port, path)
            try:
                req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
                with urllib.request.urlopen(req, timeout=3) as r:
                    body = r.read(400)
                    print('OK', port, path, r.status, r.headers.get('Content-Type'),
                          len(body), repr(body[:120]))
            except urllib.error.HTTPError as e:
                body = e.read(300)
                print('HTTP', port, path, e.code, repr(body[:120]))
            except Exception as e:
                print('ERR', port, path, type(e).__name__, str(e)[:80])


if __name__ == '__main__':
    main()
