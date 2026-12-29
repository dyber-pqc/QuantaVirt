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
#   - an ISO picked in the app arrives in QuantaCenter's storage unchanged and
#     can be chosen for a new VM; a cancelled upload leaves nothing there;
#   - the console of a VM started from that ISO, run by a real host agent and QEMU, shows the VM's
#     screen, takes keys and Ctrl+Alt+Del, and ends when it is closed, when
#     the page is reloaded and when the VM is stopped;
#   - a session that QuantaCenter ended leads back to the login page;
#   - a replaced certificate is refused until it is trusted.
#
#   QV_GUI_PGPASS=... xvfb-run -a gui-smoke.py APP QUANTACENTERD AGENT
#
# QV_GUI_ISO_MB sets the ISO's size (default 200).
#
# Needs webkit2gtk-driver, openssl, psql, xorriso, qemu-system-x86_64, a
# /var/lib/quantavirt this user may write to, and a PostgreSQL server on
# 127.0.0.1:5432 with an empty database "quantacenter" for user "postgres".

import json
import filecmp
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HOST_NAME = 'smoke-host-7f3a'
VM_NAME = 'smoke-vm-91c2'
PORT = 18443
AGENT_PORT = 18444
AGENT_TOKEN = secrets.token_hex(32)
IMAGE_DIR = '/var/lib/quantavirt/images'
ISO_NAME = 'Smoke ISO 1.0'
ISO_MB = int(os.environ.get('QV_GUI_ISO_MB', '200'))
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

AGENT_CONFIG = f'''
[server]
host = "127.0.0.1"
port = {AGENT_PORT}

[tls]
enabled = true
auto_generate = true
cert_dir = "certs"

[auth]
token = "{AGENT_TOKEN}"

[center]
url = "{SERVER}"
node_name = "{HOST_NAME}"
heartbeat_interval_secs = 2
tls_pin = ["CENTER_PIN"]

[cluster]
enabled = false
'''

# A guest in a boot sector: fills the screen (320x200, 256 colours) with
# blue, then with the colour of each key typed: its ASCII code's low 4 bits.
GUEST = bytes.fromhex(
    'fc'        # cld
    'b81300'    # mov ax, 0x13
    'cd10'      # int 0x10          ; set the video mode
    'b800a0'    # mov ax, 0xa000
    '8ec0'      # mov es, ax
    'b001'      # mov al, 1
    'e80b00'    # call fill
    'b400'      # next: mov ah, 0
    'cd16'      # int 0x16          ; wait for a key
    '240f'      # and al, 0x0f
    'e80200'    # call fill
    'ebf5'      # jmp next
    '31ff'      # fill: xor di, di
    'b900fa'    # mov cx, 64000
    'f3aa'      # rep stosb
    'c3')       # ret
BLUE, GREEN, RED = [0, 0, 170], [0, 170, 0], [170, 0, 0]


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


def cert_fingerprint(path):
    out = subprocess.check_output(
        ['openssl', 'x509', '-in', path, '-noout', '-fingerprint', '-sha256'],
        text=True)
    return out.strip().split('=', 1)[1]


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
        return cert_fingerprint(self.dir + '/certs/quantacenter.crt')

    def password(self):
        with open(self.dir + '/initial-admin-password') as f:
            return f.read().strip()


class Agent:
    """A real host agent, for one VM."""

    def __init__(self, binary):
        self.binary = os.path.abspath(binary)
        self.dir = tempfile.mkdtemp(prefix='gui-smoke-agent-')
        self.proc = None
        os.makedirs(self.dir + '/iso')
        with open(self.dir + '/iso/guest.bin', 'wb') as f:
            f.write(GUEST.ljust(2048, b'\0'))
        # Random, so that a piece lost or swapped on the way is noticed.
        # In several files, since one can have at most 4 GB.
        for i in range(ISO_MB):
            with open(f'{self.dir}/iso/padding{i // 1000}', 'ab') as f:
                f.write(os.urandom(1 << 20))
        self.iso = self.dir + '/guest.iso'
        subprocess.run(
            ['xorriso', '-as', 'mkisofs', '-quiet', '-b', 'guest.bin',
             '-no-emul-boot', '-boot-load-size', '4', '-o', self.iso,
             self.dir + '/iso'], check=True)
        shutil.rmtree(self.dir + '/iso')

    def log(self):
        with open(self.dir + '/agent.log') as f:
            return f.read()

    def start(self, center):
        with open(self.dir + '/agent.toml', 'w') as f:
            f.write(AGENT_CONFIG.replace('CENTER_PIN', center.fingerprint()))
        with open(self.dir + '/agent.log', 'w') as log:
            self.proc = subprocess.Popen(
                [self.binary, '--config', 'agent.toml', '--name', HOST_NAME],
                cwd=self.dir, stdout=log, stderr=subprocess.STDOUT)
        for _ in range(60):
            if self.proc.poll() is not None:
                break
            try:
                socket.create_connection(('127.0.0.1', AGENT_PORT), 1).close()
                return
            except OSError:
                time.sleep(0.5)
        print(self.log())
        fail('the agent did not start')

    def fingerprint(self):
        return cert_fingerprint(self.dir + '/certs/quantavirt-agent.crt')

    def open_consoles(self):
        log = self.log()
        return log.count('console: session opened') - log.count('console: session closed')

    def stop(self):
        if self.proc:
            self.proc.terminate()
            self.proc.wait()
        shutil.rmtree(self.dir, ignore_errors=True)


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

    def in_tree(self, name):
        return self.js(
            'return [...document.querySelectorAll(".tree-item")]'
            '.some(e => e.innerText.trim() === arguments[0])', name)

    def click_text(self, css, text, inside=None):
        """Click the element with this text, or the one `inside` it."""
        found = self.js(
            'const [css, text, inside] = arguments;'
            'const e = [...document.querySelectorAll(css)]'
            '.find(e => e.innerText.trim() === text);'
            'if (e) (inside ? e.querySelector(inside) : e).click();'
            'return !!e;', css, text, inside)
        if not found:
            print(self.text())
            fail(f'no {css} {text!r}')

    def click_button(self, label):
        self.click_text('button', label)

    def reload(self):
        # Until it is gone, the old page still answers.
        self.js('window.oldPage = true; location.reload()')
        wait_for('the page reloads', lambda: self.js(
            'return !window.oldPage && document.readyState === "complete"'))

    def pick_file(self, css, path):
        element = driver('POST', self.base + '/element',
                         {'using': 'css selector', 'value': css})
        driver('POST', f"{self.base}/element/{next(iter(element.values()))}/value",
               {'text': path})

    def key(self, key):
        driver('POST', self.base + '/actions', {'actions': [
            {'type': 'key', 'id': 'keyboard', 'actions': [
                {'type': 'keyDown', 'value': key},
                {'type': 'keyUp', 'value': key}]}]})

    def api(self, method, path, body=None):
        """An API request with the app's own command and login."""
        r = self.js(
            'const [method, path, body, server] = arguments;'
            'const pins = JSON.parse(localStorage.quantavirt_trusted_certs);'
            'return window.__TAURI_INTERNALS__.invoke("api_request", {'
            '  connection: {server, pin: pins[server], token: localStorage.quantavirt_token},'
            '  method, path: "/api/v1" + path, body: body && JSON.stringify(body)'
            '}).then(ok => ({ok}), error => ({error}));', method, path, body, SERVER)
        if 'error' in r:
            fail(f"{method} {path}: {r['error']}")
        return r['ok']

    def screen(self):
        """The colour in the middle of the VM's screen."""
        return self.js(
            'const c = document.querySelector("#console-screen canvas");'
            'if (!c || !c.width) return null;'
            'return [...c.getContext("2d").getImageData('
            '  c.width >> 1, c.height >> 1, 1, 1).data].slice(0, 3);')

    def wait(self, what, check, timeout=60):
        wait_for(what, check, timeout, detail=lambda: 'page:\n' + self.text())

    def sign_in(self, password):
        self.fill('#login-user', 'admin')
        self.fill('#login-pass', password)
        self.click('#login-submit')


def near(colour, want):
    return colour is not None and all(abs(a - b) < 12 for a, b in zip(colour, want))


def run_upload(app, center, agent):
    """Returns where QuantaCenter stored the ISO."""
    os.makedirs(IMAGE_DIR, exist_ok=True)
    before = set(os.listdir(IMAGE_DIR))

    def new_files():
        return sorted(set(os.listdir(IMAGE_DIR)) - before)

    app.click_text('.tree-item', 'Images')
    app.wait('the images are shown', lambda: 'No images found' in app.text())
    app.click_button('Upload ISO')
    app.wait('the upload form opens', lambda: app.has('#iso-file'))
    app.pick_file('#iso-file', agent.iso)
    app.fill('input[placeholder^="e.g. ubuntu"]', ISO_NAME)

    # Cancel once some of it is on its way.
    app.js('const button = (t) => [...document.querySelectorAll("button")]'
           '  .find(b => b.innerText.trim() === t);'
           'button("Upload").click();'
           'const poll = () => {'
           '  const sent = /Uploading .*\\s(\\d+)%/.exec(document.body.innerText);'
           '  if (sent && +sent[1] >= 10) button("Cancel upload").click();'
           '  else setTimeout(poll, 5);'
           '}; poll();')
    app.wait('an upload can be cancelled',
             lambda: app.has('#iso-error') and 'cancelled' in app.text())
    wait_for('QuantaCenter deletes what it got of it',
             lambda: 'ISO upload failed' in center.log() and not new_files(), 15,
             detail=lambda: str(new_files()) + center.log())

    start = time.time()
    app.click_button('Upload')
    app.wait('the ISO is uploaded', lambda: f'/{ISO_NAME.replace(" ", "_").replace(".", "_")}_'
             in app.text(), 60 + ISO_MB)
    print(f'{ISO_MB} MB took {time.time() - start:.1f} s')
    files = new_files()
    if len(files) != 1 or files[0].startswith('.'):
        fail(f'files in the image storage: {files}')
    path = f'{IMAGE_DIR}/{files[0]}'
    if not filecmp.cmp(path, agent.iso, shallow=False):
        fail('the stored ISO differs from the uploaded one')
    print('PASS: and stored unchanged')

    app.js('document.querySelector(".tree-item").click()')
    app.wait('back to the datacenter', lambda: 'Create VM' in app.text())
    app.click_button('Create VM')
    app.wait('a new VM can boot from it', lambda: app.js(
        'const s = document.querySelector("#vm-iso");'
        'return !!s && [...s.options].some(o => o.value === arguments[0]'
        '  && o.innerText.trim() === arguments[1])', path, ISO_NAME))
    app.click_button('Cancel')
    return path


def run_console(app, agent, iso):
    host = next(h for h in app.api('GET', '/hosts')['data'] if h['name'] == HOST_NAME)
    app.api('PUT', f"/hosts/{host['id']}/agent-credentials",
            {'agent_token': AGENT_TOKEN, 'tls_pin': agent.fingerprint()})
    vm = app.api('POST', '/vms', {
        'name': VM_NAME, 'vcpus': 1, 'memory_mb': 128, 'host_id': host['id'],
        'iso_path': iso})
    app.api('POST', f"/vms/{vm['id']}/start")
    try:
        app.reload()

        def open_console(what):
            app.wait('the host is in the tree', lambda: app.in_tree(HOST_NAME))
            if not app.in_tree(VM_NAME):
                app.click_text('.tree-item', HOST_NAME, 'button')  # expand it
            app.wait('and the VM under it', lambda: app.in_tree(VM_NAME))
            app.click_text('.tree-item', VM_NAME)
            app.wait('the VM has a console button', lambda: app.js(
                'return [...document.querySelectorAll("button")]'
                '.some(b => b.innerText.trim() === "Console")'))
            app.click_button('Console')
            app.wait(what, lambda: app.has('#console-state')
                     and 'Connected' in app.text() and app.screen() is not None)

        open_console('the console connects')
        app.wait("the VM's screen is shown", lambda: near(app.screen(), BLUE))
        app.key('b')
        app.wait('the VM gets a key', lambda: near(app.screen(), GREEN), 15)
        # Longer than the time allowed for opening the connection.
        time.sleep(35)
        app.key('d')
        app.wait('and another one after a while', lambda: near(app.screen(), RED), 15)
        app.click_button('Ctrl+Alt+Del')
        app.wait('Ctrl+Alt+Del restarts it', lambda: near(app.screen(), BLUE))
        app.click_button('Close')
        app.wait('closing the console ends the connection',
                 lambda: not app.has('#console-screen') and agent.open_consoles() == 0, 15)

        open_console('it opens again')
        app.reload()
        app.wait('reloading the page ends the connection',
                 lambda: agent.open_consoles() == 0, 15)

        open_console('it opens once more')
        app.api('POST', f"/vms/{vm['id']}/stop")
        app.wait('a stopped VM ends the console',
                 lambda: 'Disconnected' in app.text() and app.has('[role=alert]'))
        print('message:', app.js('return document.querySelector("[role=alert]").innerText'))
        app.click_button('Reconnect')
        app.wait('and says why it cannot be opened now',
                 lambda: "must be 'running'" in app.text())
        app.click_button('Close')
    finally:
        app.api('DELETE', f"/vms/{vm['id']}")


def run(app, center, agent):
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
    app.fill('input[placeholder^="https://10.0"]', f'https://127.0.0.1:{AGENT_PORT}')
    app.click_button('Register')
    app.wait('QuantaCenter stored the host registered in the app',
             lambda: sql(f"SELECT count(*) FROM hosts WHERE name = '{HOST_NAME}'") == '1')
    app.reload()
    app.wait('after a reload the app is still logged in and lists the host',
             lambda: not app.has('#login-pass') and HOST_NAME in app.text())

    run_console(app, agent, run_upload(app, center, agent))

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
    agent = Agent(sys.argv[3])
    # Tauri lets WebDriver in only with this set. A home of its own, so that
    # no earlier run's settings are used.
    home = tempfile.mkdtemp(prefix='gui-smoke-home-')
    env = dict(os.environ, TAURI_AUTOMATION='true', TAURI_WEBVIEW_AUTOMATION='true',
               HOME=home, XDG_DATA_HOME=home + '/data', XDG_CONFIG_HOME=home + '/config',
               XDG_CACHE_HOME=home + '/cache')
    proc = None
    try:
        center.start()
        agent.start(center)
        proc = subprocess.Popen(['WebKitWebDriver', '--port=4444'], env=env)
        time.sleep(1)
        app = App(sys.argv[1])
        run(app, center, agent)
        driver('DELETE', app.base)
    finally:
        if proc:
            proc.kill()
        agent.stop()
        center.stop()
        shutil.rmtree(center.dir, ignore_errors=True)
        shutil.rmtree(home, ignore_errors=True)


main()
