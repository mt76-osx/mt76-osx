#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Runs the daemon on the simulated radio against hostapd.

Build first with tests/sim/build.sh (and "swift build -c release" in app/ for
the ctl_* scenarios). Arguments select scenarios by name.
Logs stay in build/sim/run/<scenario>/. The "feth" scenario needs root and
runs only when named: see scripts/test-feth.sh.
"""
import os
import shutil
import signal
import socket
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SIM = os.path.join(ROOT, 'build', 'sim')
STA_MAC = '02:00:00:00:51:01'
SSID = 'mt76-sim'
PASSWORD = 'correct horse battery'

failures = []


class Failure(Exception):
    pass


class Run:
    def __init__(self, name, ap_lines, sta_lines, sta_global=(), ssid=SSID):
        self.dir = os.path.join(SIM, 'run', name)
        shutil.rmtree(self.dir, ignore_errors=True)
        os.makedirs(self.dir)
        ap = ['interface=sim0', 'driver=sim', 'ctrl_interface=hctrl',
              'ssid=' + ssid, 'hw_mode=g', 'channel=1', *ap_lines]
        sta = ['ctrl_interface=ctrl', *sta_global]
        if sta_lines is not None:
            sta += ['network={', '\tssid="%s"' % ssid,
                    *['\t' + l for l in sta_lines], '}']
        self.write('ap.conf', ap)
        self.write('sta.conf', sta)
        # Relative socket paths stay within the Unix socket length limit.
        self.env = dict(os.environ, MT76_SIM_DIR='.',
                        ASAN_OPTIONS='abort_on_error=0',
                        UBSAN_OPTIONS='print_stacktrace=1')
        self.procs = {}

    def write(self, name, lines):
        with open(os.path.join(self.dir, name), 'w') as f:
            f.write('\n'.join(lines) + '\n')

    def spawn(self, name, argv):
        out = open(os.path.join(self.dir, name + '.log'), 'ab')
        self.procs[name] = subprocess.Popen(argv, cwd=self.dir, env=self.env,
                                            stdout=out, stderr=out)

    def start_ap(self):
        debug = ['-d'] if os.environ.get('AP_DEBUG') else []
        self.spawn('ap', [os.path.join(SIM, 'hostapd'), '-t', *debug,
                          'ap.conf'])

    netif = 'test'

    def start_sta(self):
        self.spawn('sta', [os.path.join(SIM, 'mt76wland'), '-D', 'mt76',
                           '-i', 'mt76', '-c', 'sta.conf',
                           '-p', 'netif=' + self.netif,
                           '-t', '-d', '-f', 'sta-debug.log'])

    def stop(self, name):
        p = self.procs.pop(name, None)
        if not p:
            return None
        p.terminate()
        try:
            return p.wait(10)
        except subprocess.TimeoutExpired:
            p.kill()
            raise Failure(name + ' did not stop')

    def log(self, name):
        text = ''
        for suffix in ('.log', '-debug.log'):
            path = os.path.join(self.dir, name + suffix)
            if os.path.exists(path):
                with open(path, errors='replace') as f:
                    text += f.read()
        return text

    def count(self, name, needle):
        return self.log(name).count(needle)

    def wait(self, name, needle, timeout=30, times=1):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.count(name, needle) >= times:
                return
            for who, p in self.procs.items():
                if p.poll() is not None:
                    raise Failure('%s exited with %s' % (who, p.returncode))
            time.sleep(0.1)
        raise Failure('timed out waiting for %r (x%d) in %s' %
                      (needle, times, name))

    def cli(self, *args):
        return subprocess.run(
            [os.path.join(SIM, 'mt76cli'), '-p', 'ctrl', '-i', 'mt76',
             '-s', '.', *args], cwd=self.dir, capture_output=True, text=True,
            timeout=10).stdout

    def ap_cli(self, *args):
        return subprocess.run(
            [os.path.join(SIM, 'hostapd_cli'), '-p', 'hctrl', '-i', 'sim0',
             '-s', '.', *args], cwd=self.dir, capture_output=True, text=True,
            timeout=10).stdout

    def status(self):
        return dict(l.split('=', 1) for l in self.cli('status').splitlines()
                    if '=' in l)

    def check_clean(self):
        ap, sta = self.log('ap'), self.log('sta')
        for line in ap.splitlines():
            if 'sim-ap: ERROR' in line:
                raise Failure(line)
        for needle in ('AddressSanitizer', 'runtime error:', 'sim: CCMP failure',
                       'sim: protected frame, no key'):
            if needle in sta or needle in ap:
                raise Failure('found %r in the logs' % needle)


def connect(run):
    run.start_ap()
    time.sleep(0.5)
    run.start_sta()
    run.wait('sta', 'CTRL-EVENT-CONNECTED')


def data_path(run, times=1):
    run.wait('sta', 'link test PASSED', times=times)


def secured_data_path(run):
    data_path(run)
    run.wait('ap', 'first protected data frame decrypted')
    run.wait('ap', 'station answered a broadcast under GTK')


WPA2_AP = ['wpa=2', 'rsn_pairwise=CCMP', 'wpa_passphrase=' + PASSWORD]
PSK = 'psk="%s"' % PASSWORD


def scenario_open():
    r = Run('open', [], ['key_mgmt=NONE'])
    connect(r)
    data_path(r)
    return r


def scenario_wpa2():
    r = Run('wpa2', WPA2_AP + ['wpa_key_mgmt=WPA-PSK'],
            ['key_mgmt=WPA-PSK', PSK])
    connect(r)
    secured_data_path(r)
    st = r.status()
    expect(st.get('wpa_state') == 'COMPLETED', st)
    expect(st.get('pairwise_cipher') == 'CCMP', st)
    driver = r.cli('status', 'driver')
    expect('link=1' in driver and 'rx_decrypt_errors=0' in driver, driver)
    signal = r.cli('signal_poll')
    expect('FREQUENCY=2412' in signal, signal)
    return r


def scenario_rekey():
    r = Run('rekey', WPA2_AP + ['wpa_key_mgmt=WPA-PSK', 'wpa_group_rekey=3',
                                'wpa_ptk_rekey=7'],
            ['key_mgmt=WPA-PSK', PSK])
    connect(r)
    secured_data_path(r)
    # Both group key slots must carry traffic, twice over, across a new PTK.
    r.wait('ap', 'station answered a broadcast under GTK 2', timeout=30)
    r.wait('ap', 'station answered a broadcast under GTK 1', timeout=30,
           times=2)
    r.wait('ap', 'sim-ap: pairwise key installed', timeout=30, times=2)
    time.sleep(5)
    expect(r.status().get('wpa_state') == 'COMPLETED', r.status())
    expect(r.count('sta', 'CTRL-EVENT-DISCONNECTED') == 0, 'disconnected')
    return r


def sae_scenario(name, pwe):
    r = Run(name, WPA2_AP + ['wpa_key_mgmt=SAE', 'ieee80211w=2',
                             'sae_require_mfp=1', 'sae_pwe=%d' % pwe],
            ['key_mgmt=SAE', 'ieee80211w=2', PSK], ['sae_pwe=%d' % pwe])
    connect(r)
    secured_data_path(r)
    st = r.status()
    expect(st.get('key_mgmt') == 'SAE' and st.get('pmf') == '2', st)
    return r


def scenario_sae():
    r = sae_scenario('sae', 0)

    # A forged deauthentication must not take the link down.
    forged = bytes.fromhex('c0000000' + STA_MAC.replace(':', '') +
                           '020000005100' * 2 + '0000' + '0700')
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    cwd = os.getcwd()
    os.chdir(r.dir)
    s.sendto(forged, 'sta.sock')
    os.chdir(cwd)
    s.close()
    time.sleep(3)
    expect(r.count('sta', 'CTRL-EVENT-DISCONNECTED') == 0,
           'obeyed an unprotected deauthentication')
    expect(r.status().get('wpa_state') == 'COMPLETED', r.status())

    # The real, protected one must.
    expect('OK' in r.ap_cli('deauthenticate', STA_MAC), 'hostapd_cli failed')
    r.wait('sta', 'CTRL-EVENT-DISCONNECTED')
    r.wait('sta', 'CTRL-EVENT-CONNECTED', times=2, timeout=40)
    data_path(r, times=2)
    return r


def scenario_sae_h2e():
    return sae_scenario('sae_h2e', 1)


def scenario_psk_sha256_pmf():
    r = Run('psk_sha256_pmf',
            WPA2_AP + ['wpa_key_mgmt=WPA-PSK-SHA256', 'ieee80211w=2'],
            ['key_mgmt=WPA-PSK-SHA256', 'ieee80211w=2', PSK])
    connect(r)
    secured_data_path(r)
    expect('OK' in r.ap_cli('disassociate', STA_MAC), 'hostapd_cli failed')
    r.wait('sta', 'CTRL-EVENT-DISCONNECTED')
    r.wait('sta', 'CTRL-EVENT-CONNECTED', times=2, timeout=40)
    data_path(r, times=2)
    return r


def scenario_wrong_password():
    r = Run('wrong_password', WPA2_AP + ['wpa_key_mgmt=WPA-PSK'],
            ['key_mgmt=WPA-PSK', 'psk="not the password"'])
    r.start_ap()
    time.sleep(0.5)
    r.start_sta()
    r.wait('sta', 'reason=WRONG_KEY', timeout=60)
    expect(r.count('sta', 'CTRL-EVENT-CONNECTED') == 0, 'connected')
    expect(r.count('sta', 'link test PASSED') == 0, 'passed traffic')
    return r


def scenario_ap_restart():
    r = Run('ap_restart', WPA2_AP + ['wpa_key_mgmt=WPA-PSK'],
            ['key_mgmt=WPA-PSK', PSK])
    connect(r)
    secured_data_path(r)
    r.procs.pop('ap').kill()    # vanishes without saying goodbye
    r.wait('sta', 'CTRL-EVENT-DISCONNECTED', timeout=30)
    r.start_ap()
    r.wait('sta', 'CTRL-EVENT-CONNECTED', times=2, timeout=90)
    data_path(r, times=2)
    return r


CTL = [os.path.join(ROOT, 'app', '.build', 'release', 'mt76ctl'),
       '--ctrl', 'ctrl/mt76']


def ctl(run, *args, stdin=None):
    """Runs mt76ctl, the tool a person uses, against the simulated daemon."""
    p = subprocess.run([*CTL, *args], cwd=run.dir, input=stdin,
                       capture_output=True, text=True, timeout=90)
    return p.returncode, p.stdout + p.stderr


def ctl_scenario(name, ap_lines, security):
    r = Run(name, ap_lines, None, ['update_config=1'])
    r.start_ap()
    time.sleep(0.5)
    r.start_sta()
    r.wait('sta', 'Successfully initialized')
    time.sleep(1)

    code, out = ctl(r, 'scan')
    expect(code == 0 and SSID in out and ' %s ' % security in out, out)

    secret = ['--open'] if security == 'Open' else ['--password-stdin']
    if security == 'Open':
        code, out = ctl(r, 'connect', SSID)
        expect(code != 0 and '--open' in out, out)
    else:
        code, out = ctl(r, 'connect', SSID, *secret, stdin='not the password\n')
        expect(code != 0 and 'password' in out, out)
        expect(ctl(r, 'saved') == (0, ''), 'kept a network that failed')
        code, out = ctl(r, 'connect', SSID, *secret, stdin='short\n')
        expect(code != 0 and '8 to 63' in out, out)

    code, out = ctl(r, 'connect', SSID, *secret, stdin=PASSWORD + '\n')
    expect(code == 0 and 'connected' in out, out)
    data_path(r)
    code, out = ctl(r, 'status')
    expect(code == 0 and 'COMPLETED' in out and SSID in out
           and 'backend test' in out, out)
    expect(ctl(r, 'saved') == (0, SSID + '\n'), ctl(r, 'saved'))
    with open(os.path.join(r.dir, 'sta.conf')) as f:
        expect('network={' in f.read(), 'not written to the configuration')

    # A new daemon reconnects by itself from the saved configuration.
    expect(r.stop('sta') == 0, 'the daemon did not exit cleanly')
    connected = r.count('sta', 'CTRL-EVENT-CONNECTED')
    r.start_sta()
    r.wait('sta', 'CTRL-EVENT-CONNECTED', times=connected + 1, timeout=40)

    code, out = ctl(r, 'disconnect')
    expect(code == 0, out)
    time.sleep(0.5)
    expect('DISCONNECTED' in ctl(r, 'status')[1], ctl(r, 'status'))
    expect(ctl(r, 'forget', SSID)[0] == 0, 'forget failed')
    expect(ctl(r, 'saved') == (0, ''), 'still saved')
    return r


def scenario_ctl_wpa2():
    return ctl_scenario('ctl_wpa2', WPA2_AP + ['wpa_key_mgmt=WPA-PSK'], 'WPA2')


def scenario_ctl_wpa3():
    return ctl_scenario('ctl_wpa3',
                        WPA2_AP + ['wpa_key_mgmt=SAE', 'ieee80211w=2',
                                   'sae_pwe=2'], 'WPA3')


def scenario_ctl_transition():
    return ctl_scenario('ctl_transition',
                        WPA2_AP + ['wpa_key_mgmt=WPA-PSK SAE', 'ieee80211w=1'],
                        'WPA2/WPA3')


def scenario_ctl_open():
    return ctl_scenario('ctl_open', [], 'Open')


def scenario_ctl_mishaps():
    """Attempts that fail or are given up must not cost a saved network."""
    name = 'Bluebird Café'
    elsewhere = ['network={', '\tssid="elsewhere"', '\tkey_mgmt=NONE', '}']
    r = Run('ctl_mishaps', WPA2_AP + ['wpa_key_mgmt=WPA-PSK'], None,
            ['update_config=1', *elsewhere], ssid=name)
    r.start_ap()
    time.sleep(0.5)
    r.start_sta()
    r.wait('sta', 'Successfully initialized')
    time.sleep(1)

    def intact():
        code, out = ctl(r, 'saved')
        expect(code == 0 and sorted(out.split('\n')) ==
               ['', name, 'elsewhere'], out)
        expect('DISABLED' not in r.cli('list_networks'),
               r.cli('list_networks'))
        with open(os.path.join(r.dir, 'sta.conf')) as f:
            text = f.read()
        expect(text.count('network={') == 2 and 'disabled=1' not in text, text)

    code, out = ctl(r, 'connect', name, '--password-stdin',
                    stdin=PASSWORD + '\n')
    expect(code == 0, out)
    code, out = ctl(r, 'status')
    expect('network:  ' + name in out, out)
    intact()

    ctl(r, 'connect', name, '--password-stdin', stdin='short\n')
    intact()
    connected = r.count('sta', 'CTRL-EVENT-CONNECTED')
    code, out = ctl(r, 'connect', name, '--password-stdin',
                    stdin='not the password\n')
    expect(code != 0 and 'password' in out, out)
    intact()
    # and the daemon goes back to the network that worked
    r.wait('sta', 'CTRL-EVENT-CONNECTED', times=connected + 1, timeout=40)

    # Anyone can put up an open network with the same name.
    code, out = ctl(r, 'connect', name, '--hidden', '--open')
    expect(code != 0 and 'forget' in out, out)
    intact()

    for number in (signal.SIGINT, signal.SIGTERM):
        p = subprocess.Popen([*CTL, 'connect', 'nowhere', '--hidden',
                              '--open'], cwd=r.dir, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
        time.sleep(1.5)
        expect('DISABLED' in r.cli('list_networks'), 'not trying to connect')
        p.send_signal(number)
        expect(p.wait(10) == 130, 'exit code %s' % p.returncode)
        intact()
    return r


def sh(*argv):
    p = subprocess.run(argv, capture_output=True, text=True, timeout=30)
    return p.returncode, p.stdout.strip()


def interfaces():
    return set(sh('/sbin/ifconfig', '-l')[1].split())


def scenario_feth():
    """Needs root: real macOS interfaces, DHCP client and ping."""
    before = interfaces()
    r = Run('feth', WPA2_AP + ['wpa_key_mgmt=WPA-PSK'],
            ['key_mgmt=WPA-PSK', PSK])
    r.netif = 'feth'
    connect(r)
    r.wait('sta', 'requesting an address on feth')
    interface = r.log('sta').split('requesting an address on ')[1].split()[0]
    print('    interface %s' % interface)
    deadline = time.time() + 20
    address = ''
    while time.time() < deadline and address != '192.0.2.50':
        address = sh('/usr/sbin/ipconfig', 'getifaddr', interface)[1]
        time.sleep(0.5)
    expect(address == '192.0.2.50', 'macOS got no lease: %r' % address)
    print('    macOS DHCP client got %s' % address)
    mac = sh('/sbin/ifconfig', interface)[1]
    expect('ether ' + STA_MAC in mac, mac)
    code, out = sh('/sbin/ping', '-b', interface, '-c', '20', '-i', '0.1',
                   '192.0.2.1')
    print('    ' + (out.splitlines()[-2] if out.count('\n') > 1 else out))
    expect(code == 0 and ' 0.0% packet loss' in out, out)
    expect(r.stop('sta') == 0, 'the daemon did not exit cleanly')
    time.sleep(1)
    left = interfaces() - before
    expect(not left, 'interfaces left behind: %s' % left)
    print('    interfaces removed')
    return r


def expect(condition, detail):
    if not condition:
        raise Failure('unexpected: %s' % (detail,))


SCENARIOS = {n[len('scenario_'):]: f for n, f in list(globals().items())
             if n.startswith('scenario_')}


def main():
    everyday = [n for n in SCENARIOS if n != 'feth']
    if 'feth' in sys.argv[1:] and os.geteuid() != 0:
        sys.exit('the feth scenario needs root')
    for name in sys.argv[1:] or everyday:
        started = time.time()
        made = []
        original = Run.__init__

        def track(self, *a, **kw):
            original(self, *a, **kw)
            made.append(self)

        Run.__init__ = track
        error = None
        try:
            SCENARIOS[name]()
        except Failure as e:
            error = str(e)
        finally:
            Run.__init__ = original
        for r in made:
            try:
                code = r.stop('sta')
                r.stop('ap')
                if not error and code not in (None, 0):
                    error = 'the daemon exited with %s' % code
                if not error:
                    r.check_clean()
            except Failure as e:
                error = error or str(e)
        print('%-4s %-16s %5.1f s%s' % ('FAIL' if error else 'ok', name,
                                        time.time() - started,
                                        '  ' + error if error else ''),
              flush=True)
        if error:
            failures.append(name)
    print('%d scenario(s) failed' % len(failures) if failures
          else 'all scenarios passed')
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
