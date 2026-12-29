#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
#
# Smoke test of the desktop app (tools/quantavirt-gui), Linux only.
#
# Runs the built app under WebKitWebDriver against a stand-in QuantaCenter on
# localhost:8443, gives it a session, and checks that:
#   - the window opens and shows the app's own pages, not the dev server's;
#   - the page's requests go through the app's IPC commands (api_get in
#     src-tauri/src/commands.rs) to QuantaCenter;
#   - what QuantaCenter answers is on the screen.
#
#   xvfb-run -a gui-smoke.py target/release/quantavirt-gui
#
# Needs webkit2gtk-driver.

import base64
import http.server
import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

HOST_NAME = 'smoke-host-7f3a'
DRIVER = 'http://127.0.0.1:4444'
seen = []


class Center(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        # A web page's own fetch() carries an Origin; the IPC proxy's does not.
        seen.append((self.path, self.headers.get('Origin')))
        answer = []
        if self.path.startswith('/api/v1/hosts'):
            answer = [{'id': 'h1', 'name': HOST_NAME, 'address': 'https://h1',
                       'state': 'online', 'vcpus_total': 8, 'vcpus_used': 1,
                       'memory_mb': 8192, 'memory_used': 1024,
                       'pqc_capable': True, 'version': '0', 'last_seen': None,
                       'created_at': '2026-01-01T00:00:00Z'}]
        body = json.dumps(answer).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def driver(method, path, body=None):
    req = urllib.request.Request(
        DRIVER + path, method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.load(r)['value']
    except urllib.error.HTTPError as e:
        sys.exit(f'FAIL: WebDriver {method} {path}: {e.read().decode()}')


def wait_for(what, check, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        if check():
            print('PASS:', what)
            return
        time.sleep(0.5)
    print('requests seen:', seen)
    sys.exit('FAIL: ' + what)


def token():
    def part(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip('=')
    claims = {'username': 'smoke', 'role': 'admin', 'exp': int(time.time()) + 3600}
    return '.'.join([part({'alg': 'none'}), part(claims), 'x'])


def main():
    app = os.path.abspath(sys.argv[1])
    center = http.server.ThreadingHTTPServer(('127.0.0.1', 8443), Center)
    threading.Thread(target=center.serve_forever, daemon=True).start()
    # Tauri lets WebDriver in only with this set.
    env = dict(os.environ, TAURI_AUTOMATION='true', TAURI_WEBVIEW_AUTOMATION='true')
    proc = subprocess.Popen(['WebKitWebDriver', '--port=4444'], env=env)
    try:
        time.sleep(1)
        s = driver('POST', '/session', {'capabilities': {'alwaysMatch': {
            'webkitgtk:browserOptions': {'binary': app, 'args': []}}}})
        base = f"/session/{s['sessionId']}"

        def js(code, *args):
            return driver('POST', base + '/execute/sync', {'script': code, 'args': args})

        def text():
            return js('return document.body ? document.body.innerText : ""') or ''

        wait_for('the login page is shown', lambda: 'Username' in text()
                 or js('return !!document.querySelector("input[type=password]")'))
        print('page:', js('return location.href'))
        js('localStorage.setItem("quantavirt_token", arguments[0]); location.reload()', token())
        wait_for('QuantaCenter was asked for its hosts',
                 lambda: any(p.startswith('/api/v1/hosts') for p, _ in seen))
        if any(origin for _, origin in seen):
            print('requests seen:', seen)
            sys.exit('FAIL: the page made requests itself, not through the app')
        print('PASS: all requests came through the app\'s IPC commands')
        wait_for('the host QuantaCenter returned is on the screen',
                 lambda: HOST_NAME in text())
        driver('DELETE', base)
    finally:
        proc.kill()


main()
