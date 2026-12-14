#!/usr/bin/env python3
"""A fake Oracle Object Storage native API for testing the oci:// filesystem.

It verifies the HTTP signature of every request the way OCI does (draft-cavage-http-signatures-12, rsa-sha256 over
`date`, `(request-target)` and `host`, with the public key of the test principal) and answers 403 NotAuthenticated
when it does not hold, so the filesystem's signing is tested against an independent implementation, not just
against itself.

Serves <root>/<bucket>/<key> as `/n/<namespace>/b/<bucket>/o/<url-encoded key>` (GET, HEAD, Range) and lists a
bucket as `/n/<namespace>/b/<bucket>/o?prefix=&start=&limit=&fields=` with `nextStartWith` paging, at most
--page-size objects at a time so that paging is exercised.

    fake_oci_server.py --root DIR --public-key key.pub.pem --namespace ns --key-id 'tenancy/user/fingerprint' [--key-id 'ST$token'] --port 8765

Every request is appended to --log as `METHOD target status`, so a test can see what was sent.
"""
import argparse
import base64
import email.utils
import hashlib
import http.server
import json
import os
import re
import sys
import threading
import time
import urllib.parse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

MAX_SKEW_SECONDS = 300
SIGNATURE_FIELDS = re.compile(r'(\w+)="([^"]*)"')


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, args):
        super().__init__(address, Handler)
        self.args = args
        self.public_key = serialization.load_pem_public_key(open(args.public_key, 'rb').read())
        self.log_lock = threading.Lock()


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *args):  # silence the default stderr log
        pass

    # --- helpers -----------------------------------------------------------------------------------------
    def send(self, status, body=b'', headers=None, content_type='application/json'):
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)) if self.command != 'HEAD' or body else '0')
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header('opc-request-id', 'fake-request-id')
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)
        with self.server.log_lock:
            if self.server.args.log:
                with open(self.server.args.log, 'a', encoding='utf-8') as log:
                    log.write(f'{self.command} {self.path} {status}\n')

    def error(self, status, code, message):
        self.send(status, json.dumps({'code': code, 'message': message}).encode())

    def authenticated(self):
        """True when the request carries a valid signature from the test principal; else answers 403 and False."""
        header = self.headers.get('Authorization', '')
        if not header.startswith('Signature '):
            self.error(403, 'NotAuthenticated', 'no signature')
            return False
        fields = dict(SIGNATURE_FIELDS.findall(header))
        if fields.get('algorithm') != 'rsa-sha256' or fields.get('version') != '1':
            self.error(403, 'NotAuthenticated', 'unsupported algorithm')
            return False
        if fields.get('keyId') not in self.server.args.key_id:
            self.error(403, 'NotAuthenticated', f'unknown keyId {fields.get("keyId")!r}')
            return False
        names = fields.get('headers', '').split(' ')
        if names != ['date', '(request-target)', 'host']:
            self.error(403, 'NotAuthenticated', f'unexpected signed headers {names}')
            return False
        date = self.headers.get('date')
        try:
            when = email.utils.parsedate_to_datetime(date).timestamp()
        except (TypeError, ValueError):
            self.error(403, 'NotAuthenticated', 'bad date')
            return False
        if abs(time.time() - when) > MAX_SKEW_SECONDS:
            self.error(403, 'NotAuthenticated', 'date too far from now')
            return False
        lines = {
            'date': f'date: {date}',
            '(request-target)': f'(request-target): {self.command.lower()} {self.path}',
            'host': f'host: {self.headers.get("host")}',
        }
        signing = '\n'.join(lines[name] for name in names).encode()
        try:
            self.server.public_key.verify(base64.b64decode(fields['signature']), signing, padding.PKCS1v15(),
                                          hashes.SHA256())
        except (InvalidSignature, KeyError, ValueError):
            self.error(403, 'NotAuthenticated', 'the signature does not match')
            return False
        return True

    def bucket_dir(self, bucket):
        path = os.path.join(self.server.args.root, bucket)
        return path if os.path.isdir(path) else None

    # --- routes ------------------------------------------------------------------------------------------
    def handle_any(self):
        if not self.authenticated():
            return
        parts = urllib.parse.urlsplit(self.path)
        match = re.fullmatch(r'/n/([^/]+)/b/([^/]+)/o(?:/(.*))?', parts.path)
        if not match or urllib.parse.unquote(match.group(1)) != self.server.args.namespace:
            self.error(404, 'NamespaceNotFound', 'no such namespace')
            return
        bucket = urllib.parse.unquote(match.group(2))
        root = self.bucket_dir(bucket)
        if root is None:
            self.error(404, 'BucketNotFound', f'no bucket {bucket}')
            return
        if match.group(3) is None:
            self.list_objects(root, urllib.parse.parse_qs(parts.query))
        else:
            self.object(root, urllib.parse.unquote(match.group(3)))

    def all_keys(self, root):
        keys = []
        for directory, _, files in os.walk(root):
            for name in files:
                keys.append(os.path.relpath(os.path.join(directory, name), root).replace(os.sep, '/'))
        return sorted(keys)

    def list_objects(self, root, query):
        prefix = query.get('prefix', [''])[0]
        start = query.get('start', [''])[0]
        limit = min(int(query.get('limit', ['1000'])[0]), self.server.args.page_size)
        keys = [k for k in self.all_keys(root) if k.startswith(prefix) and (not start or k >= start)]
        page, rest = keys[:limit], keys[limit:]
        objects = []
        for key in page:
            stat = os.stat(os.path.join(root, key))
            objects.append({'name': key, 'size': stat.st_size, 'etag': hashlib.md5(key.encode()).hexdigest(),
                            'timeModified': '2026-12-13T12:00:00.000Z'})
        answer = {'objects': objects, 'prefixes': []}
        if rest:
            answer['nextStartWith'] = rest[0]
        self.send(200, json.dumps(answer).encode())

    def object(self, root, key):
        path = os.path.normpath(os.path.join(root, key))
        if not path.startswith(os.path.normpath(root) + os.sep) or not os.path.isfile(path):
            self.error(404, 'ObjectNotFound', f'no object {key}')
            return
        data = open(path, 'rb').read()
        headers = {'ETag': hashlib.md5(key.encode()).hexdigest(),
                   'Last-Modified': 'Sun, 13 Dec 2026 12:00:00 GMT', 'Accept-Ranges': 'bytes'}
        requested = self.headers.get('Range')
        if requested:
            match = re.fullmatch(r'bytes=(\d+)-(\d*)', requested)
            if not match:
                self.error(416, 'InvalidRange', requested)
                return
            first = int(match.group(1))
            last = min(int(match.group(2)) if match.group(2) else len(data) - 1, len(data) - 1)
            if first >= len(data):
                self.error(416, 'InvalidRange', requested)
                return
            headers['Content-Range'] = f'bytes {first}-{last}/{len(data)}'
            self.send(206, data[first:last + 1], headers, 'application/octet-stream')
            return
        if self.command == 'HEAD':
            headers['Content-Length'] = str(len(data))
            self.send_response(200)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header('Content-Type', 'application/octet-stream')
            self.end_headers()
            with self.server.log_lock:
                if self.server.args.log:
                    with open(self.server.args.log, 'a', encoding='utf-8') as log:
                        log.write(f'{self.command} {self.path} 200\n')
            return
        self.send(200, data, headers, 'application/octet-stream')

    do_GET = handle_any
    do_HEAD = handle_any


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--root', required=True)
    parser.add_argument('--public-key', required=True)
    parser.add_argument('--namespace', default='ns')
    parser.add_argument('--key-id', required=True, action='append', help='an accepted keyId; repeatable')
    parser.add_argument('--port', type=int, default=0)
    parser.add_argument('--page-size', type=int, default=2)
    parser.add_argument('--log')
    args = parser.parse_args()
    server = Server(('127.0.0.1', args.port), args)
    print(server.server_address[1], flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        sys.exit(0)


if __name__ == '__main__':
    main()
