#!/usr/bin/env python3
"""Serve deterministic feed responses inside the Q022 loopback namespace."""

import argparse
from collections import Counter
from contextlib import nullcontext
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
from time import time_ns


FIRST_MODIFIED = 'Mon, 14 Dec 2026 10:00:00 GMT'
SECOND_MODIFIED = 'Mon, 14 Dec 2026 11:00:00 GMT'


def serve(inputs, run, timing=False):
    requests = Counter()
    with (run / 'peer.jsonl').open('w', buffering=1) as log, (
            (run / 'peer-timing.jsonl').open('w', buffering=1) if timing else nullcontext()) as clock:
        class Handler(BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def do_GET(self):
                parts = self.path.strip('/').split('/')
                if len(parts) != 3:
                    self.send_error(404)
                    return
                backend, case, feed = parts
                if backend not in ('core', 'advanced') or case not in inputs['variants'] or feed not in ('A', 'B'):
                    self.send_error(404)
                    return
                requests[self.path] += 1
                count = requests[self.path]
                received_ns = time_ns()
                first = count == 1
                variant = inputs['variants'][case]
                status = 200 if feed == 'A' else variant['initial' if first else 'update']
                body = ''
                if status == 200:
                    if feed == 'A':
                        body = inputs['a_initial' if first else 'a_update']
                    else:
                        body = inputs['b_initial'] if first or variant['body'] == 'initial' else variant['body']
                content = body.encode()
                modified = (FIRST_MODIFIED if first else SECOND_MODIFIED) if status == 200 else None
                print(json.dumps({'backend': backend, 'variant': case, 'feed': feed, 'request': count,
                                  'conditional': self.headers.get('If-Modified-Since'), 'status': status,
                                  'last_modified': modified}), file=log)
                self.send_response(status)
                if modified:
                    self.send_header('Last-Modified', modified)
                self.send_header('Connection', 'close')
                self.send_header('Content-Length', str(len(content)))
                self.end_headers()
                self.wfile.write(content)
                self.wfile.flush()
                if timing:
                    print(json.dumps({'backend': backend, 'variant': case, 'feed': feed,
                                      'request': count, 'received_unix_ns': received_ns,
                                      'responded_unix_ns': time_ns()}), file=clock)

        with HTTPServer(('127.0.0.1', 0), Handler) as server:
            (run / 'peer-port').write_text(str(server.server_port))
            server.serve_forever()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('inputs', type=Path)
    parser.add_argument('run', type=Path)
    parser.add_argument('--timing', action='store_true')
    args = parser.parse_args()
    serve(json.loads(args.inputs.read_bytes()), args.run, args.timing)
