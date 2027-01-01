"""Page Système : état de la machine, lecture seule. Nom, réseau, heure et syslog : configuration signée de l'appliance (ksocle)."""
from __future__ import annotations

import json
import os
import socket

from .ops import run


def info() -> dict:
    addrs = []
    out = run(['ip', '-j', '-4', 'addr', 'show', 'scope', 'global'], check=False)
    try:
        for i in json.loads(out or '[]'):
            for a in i.get('addr_info', []):
                addrs.append({'interface': i['ifname'], 'address': f"{a['local']}/{a['prefixlen']}"})
    except ValueError:
        pass
    up = float(open('/proc/uptime').read().split()[0])
    mem = {}
    for l in open('/proc/meminfo').read().splitlines():
        k, _, v = l.partition(':')
        if k in ('MemTotal', 'MemAvailable'):
            mem[k] = int(v.split()[0]) * 1024
    osname = ''
    try:
        for l in open('/etc/os-release').read().splitlines():
            if l.startswith('PRETTY_NAME='):
                osname = l.split('=', 1)[1].strip('"')
    except OSError:
        pass
    synced = 'yes' in run(['timedatectl', 'show', '-p', 'NTPSynchronized', '--value'], check=False).strip()
    return {'hostname': socket.gethostname(), 'addresses': addrs, 'uptime': int(up),
            'kernel': os.uname().release, 'load': os.getloadavg(), 'os': f'{osname} · Linux {os.uname().release}',
            'mem_total': mem.get('MemTotal'), 'mem_available': mem.get('MemAvailable'), 'time_synced': synced}
