#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
#
# Smoke test of the desktop app (tools/quantavirt-gui), Linux only.
#
# Runs the built app under WebKitWebDriver against a real QuantaCenter with
# its default TLS policy (X25519MLKEM768 required) and a self-signed
# certificate, on an address that is not the app's default. Works the login
# page as a user would and checks that:
#   - the window opens and shows the app's own pages, not the dev server's;
#   - an unknown certificate is shown, with the right fingerprint, before the
#     password is sent, and is accepted only once the user trusts it;
#   - a wrong password is refused, the right one logs in, and the login
#     survives a reload;
#   - logged-in requests are authenticated: a host registered in the app is
#     stored by QuantaCenter and listed;
#   - a session that QuantaCenter ended leads back to the login page;
#   - a replaced certificate is refused until it is trusted.
#
#   QV_GUI_PGPASS=... xvfb-run -a gui-smoke.py APP QUANTACENTERD
#
# Needs webkit2gtk-driver, openssl, psql and a PostgreSQL server on
# 127.0.0.1:5432 with an empty database "quantacenter" for user "postgres".

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HOST_NAME = 'smoke-host-7f3a'
PORT = 18443
SERVER = f'https://127.0.0.1:{PORT}'
DRIVER = 'http://127.0.0.1:4444'
PGPASS = os.environ['QV_GUI_PGPASS']
ELEMENT = 'element-6066-11e4-a52e-4f735466cecf'

CONFIG = f'''
[server]
host = "127.0.0.1"
port = {PORT}

[tls]
enabled = true
auto_generate = true
cert_dir = "certs"

[database]
host = "127.0.0.1"
port = 5432
dbname = "quantacenter"
user = "postgres"
password = "{PGPASS}"
'''


def fail(what):
    sys.exit('FAIL: ' + what)


def wait_for(what, check, timeout=60, detail=None):
    end = time.time() + timeout
    while time.time() < end:
        if check():
            print('PASS:', what, flush=True)
            return
        time.sleep(0.5)
    if detail:
        print(detail())
    fail(what)


def sql(query):
    return subprocess.run(
        ['psql', '-h', '127.0.0.1', '-U', 'postgres', '-d', 'quantacenter',
         '-v', 'ON_ERROR_STOP=1', '-qAtc', query],
        env=dict(os.environ, PGPASSWORD=PGPASS), check=True,
        stdout=subprocess.PIPE, text=True).stdout.strip()


class Center:
    """A real quantacenterd in a directory of its own."""

    def __init__(self, binary):
        self.binary = os.path.abspath(binary)
        self.dir = tempfile.mkdtemp(prefix='gui-smoke-')
        self.proc = None
        with open(self.dir + '/quantacenter.toml', 'w') as f:
            f.write(CONFIG)

    def log(self):
        with open(self.dir + '/quantacenter.log') as f:
            return f.read()

    def start(self):
        with open(self.dir + '/quantacenter.log', 'a') as log:
            self.proc = subprocess.Popen(
                [self.binary, '--config', 'quantacenter.toml'],
                cwd=self.dir, stdout=log, stderr=subprocess.STDOUT)
        for _ in range(120):
            if self.proc.poll() is not None:
                break
            try:
                socket.create_connection(('127.0.0.1', PORT), 1).close()
                return
            except OSError:
                time.sleep(0.5)
        print(self.log())
        fail('QuantaCenter did not start')

    def stop(self):
        if self.proc:
            self.proc.terminate()
            try:
                self.proc.wait(20)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
            self.proc = None

    def fingerprint(self):
        out = subprocess.check_output(
            ['openssl', 'x509', '-in', self.dir + '/certs/quantacenter.crt',
             '-noout', '-fingerprint', '-sha256'], text=True)
        return out.strip().split('=', 1)[1]

    def password(self):
        with open(self.dir + '/initial-admin-password') as f:
            return f.read().strip()


def driver(method, path, body=None):
    req = urllib.request.Request(
        DRIVER + path, method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.load(r)['value']
    except urllib.error.HTTPError as e:
        fail(f'WebDriver {method} {path}: {e.read().decode()}')


class App:
    def __init__(self, binary):
        s = driver('POST', '/session', {'capabilities': {'alwaysMatch': {
            'webkitgtk:browserOptions': {
                'binary': os.path.abspath(binary), 'args': []}}}})
        self.base = f"/session/{s['sessionId']}"

    def js(self, code, *args):
        return driver('POST', self.base + '/execute/sync',
                      {'script': code, 'args': args})

    def text(self):
        return self.js('return document.body ? document.body.innerText : ""') or ''

    def has(self, css):
        return self.js('return !!document.querySelector(arguments[0])', css)

    def value(self, css):
        return self.js('return document.querySelector(arguments[0]).value', css)

    def element(self, css):
        e = driver('POST', self.base + '/element',
                   {'using': 'css selector', 'value': css})
        return f'{self.base}/element/{e[ELEMENT]}'

    def fill(self, css, text):
        e = self.element(css)
        driver('POST', e + '/clear', {})
        driver('POST', e + '/value', {'text': text})

    def click(self, css):
        driver('POST', self.element(css) + '/click', {})

    def click_button(self, label):
        found = self.js(
            'const b = [...document.querySelectorAll("button")]'
            '.find(b => b.innerText.trim() === arguments[0]);'
            'if (b) b.click(); return !!b;', label)
        if not found:
            print(self.text())
            fail(f'no button {label!r}')

    def wait(self, what, check, timeout=60):
        wait_for(what, check, timeout, detail=lambda: 'page:\n' + self.text())

    def sign_in(self, password):
        self.fill('#login-user', 'admin')
        self.fill('#login-pass', password)
        self.click('#login-submit')


def run(app, center):
    app.wait('the login page is shown', lambda: app.has('#login-pass'))
    print('page:', app.js('return location.href'))
    if app.value('#login-server') != 'https://localhost:8443':
        fail(f"default server address is {app.value('#login-server')!r}")

    # Unknown certificate: shown first, password not sent.
    first = center.fingerprint()
    app.fill('#login-server', SERVER)
    app.sign_in('wrong-password')
    app.wait('the unknown certificate is shown', lambda: app.has('#login-fingerprint'))
    shown = app.js('return document.querySelector("#login-fingerprint").innerText').strip()
    if shown != first:
        fail(f'fingerprint shown is {shown}, the certificate has {first}')
    print('PASS: with the right fingerprint')
    if 'Failed login' in center.log():
        fail('the password was sent before the certificate was trusted')
    print('PASS: and the password was not sent')

    # Trusted: now the password is checked.
    app.click('#login-trust')
    wait_for('QuantaCenter got the login once the certificate was trusted',
             lambda: "Failed login for 'admin'" in center.log(), detail=center.log)
    app.wait('a wrong password is refused',
             lambda: app.has('[role=alert]') and not app.has('#login-trust'))
    print('message:', app.js('return document.querySelector("[role=alert]").innerText'))
    app.sign_in(center.password())
    app.wait('the right password logs in',
             lambda: not app.has('#login-pass') and 'Logout' in app.text())

    # A logged-in write and read.
    app.click_button('Add Host')
    app.wait('the host dialog opens', lambda: app.has('input[placeholder="node-01"]'))
    app.fill('input[placeholder="node-01"]', HOST_NAME)
    app.fill('input[placeholder^="https://10.0"]', 'https://127.0.0.1:1')
    app.click_button('Register')
    app.wait('QuantaCenter stored the host registered in the app',
             lambda: sql(f"SELECT count(*) FROM hosts WHERE name = '{HOST_NAME}'") == '1')
    app.js('location.reload()')
    app.wait('after a reload the app is still logged in and lists the host',
             lambda: not app.has('#login-pass') and HOST_NAME in app.text())

    # QuantaCenter ends the session.
    sql('DELETE FROM sessions')
    app.wait('an ended session leads back to the login page',
             lambda: app.has('#login-pass') and 'Session expired' in app.text())
    if app.value('#login-server') != SERVER:
        fail(f"the server address was not kept: {app.value('#login-server')!r}")

    # Another certificate on the same address.
    center.stop()
    shutil.rmtree(center.dir + '/certs')
    center.start()
    if center.fingerprint() == first:
        fail('the certificate was not replaced')
    app.sign_in(center.password())
    app.wait('a replaced certificate is refused',
             lambda: app.has('#login-trust') and 'not the one you trusted' in app.text())
    if sql('SELECT count(*) FROM sessions') != '0':
        fail('logged in through an untrusted certificate')
    app.click('#login-trust')
    app.wait('and works once it is trusted',
             lambda: not app.has('#login-pass') and HOST_NAME in app.text())


def main():
    center = Center(sys.argv[2])
    # Tauri lets WebDriver in only with this set. A home of its own, so that
    # no earlier run's settings are used.
    home = tempfile.mkdtemp(prefix='gui-smoke-home-')
    env = dict(os.environ, TAURI_AUTOMATION='true', TAURI_WEBVIEW_AUTOMATION='true',
               HOME=home, XDG_DATA_HOME=home + '/data', XDG_CONFIG_HOME=home + '/config',
               XDG_CACHE_HOME=home + '/cache')
    proc = None
    try:
        center.start()
        proc = subprocess.Popen(['WebKitWebDriver', '--port=4444'], env=env)
        time.sleep(1)
        app = App(sys.argv[1])
        run(app, center)
        driver('DELETE', app.base)
    finally:
        if proc:
            proc.kill()
        center.stop()
        shutil.rmtree(center.dir, ignore_errors=True)
        shutil.rmtree(home, ignore_errors=True)


main()
