#!/usr/bin/env python3
"""UX Cloud — диагностика сети Linux. Python 3.8+. Изменяет только файл отчёта."""

import argparse
import collections
import datetime as dt
import ipaddress
import os
import platform
import re
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import tempfile
import time
from pathlib import Path

VERSION = "1.1.0"
os.environ.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C")
NET = Path("/sys/class/net")
WARN = set()
STOP = False
CT = Path("/proc/sys/net/netfilter")
FIELDS = (
    "rx_bytes rx_packets rx_errors rx_dropped rx_missed_errors rx_nohandler "
    "rx_fifo_errors rx_over_errors rx_crc_errors rx_frame_errors rx_length_errors "
    "tx_bytes tx_packets tx_errors tx_dropped tx_fifo_errors tx_carrier_errors "
    "tx_aborted_errors collisions"
).split()
PROTO = set(
    (
        "Tcp.ActiveOpens Tcp.PassiveOpens Tcp.AttemptFails Tcp.EstabResets Tcp.OutSegs "
        "Tcp.RetransSegs Tcp.InErrs Tcp.OutRsts Udp.InErrors Udp.NoPorts Udp.RcvbufErrors "
        "Udp.SndbufErrors Udp.InCsumErrors Ip.InDiscards Ip.OutDiscards Ip.OutNoRoutes "
        "Ip.ReasmFails Ip.FragFails TcpExt.ListenDrops TcpExt.ListenOverflows "
        "TcpExt.SyncookiesSent TcpExt.TCPBacklogDrop TcpExt.TCPRcvQDrop "
        "TcpExt.TCPTimeouts TcpExt.TCPSynRetrans TcpExt.TCPMemoryPressures "
        "TcpExt.TCPAbortOnMemory TcpExt.TCPReqQFullDrop TcpExt.TCPReqQFullDoCookies "
        "TcpExt.TCPFastRetrans TcpExt.IPReversePathFilter IpExt.InNoRoutes"
    ).split()
)


def utc():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def read(p):
    try:
        return Path(p).read_text(errors="replace").strip()
    except OSError:
        return ""


def number(p):
    s = read(p)
    return int(s) if s.isdigit() else None


def run(*args, timeout=4, quiet=False):
    try:
        p = subprocess.run(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            errors="replace",
            timeout=timeout,
        )
        if p.returncode == 0:
            return p.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    if not quiet:
        WARN.add("Недоступно " + " ".join(args[:2]))
    return ""


def detect():
    devices = [d.name for d in NET.iterdir() if d.name != "lo"]
    routes = read("/proc/net/route").splitlines()[1:]
    defaults = [
        r.split() for r in routes if len(r.split()) >= 8 and r.split()[1] == "00000000"
    ]
    defaults.sort(key=lambda r: int(r[6]))
    if defaults:
        return defaults[0][0]
    return next((d for d in devices if read(NET / d / "operstate") == "up"), None)


def ctstats():
    lines = read("/proc/net/stat/nf_conntrack").splitlines()
    out = collections.Counter()
    if len(lines) > 1:
        for line in lines[1:]:
            for k, v in zip(lines[0].split(), line.split()):
                if k != "entries" and re.fullmatch("[a-fA-F0-9]+", v):
                    out["ct." + k] += int(v, 16)
    elif shutil.which("conntrack"):
        for k, v in re.findall(r"(\w+)=(\d+)", run("conntrack", "-S")):
            if k not in ("cpu", "entries"):
                out["ct." + k] += int(v)
    if not out:
        WARN.add(
            "Нет статистики ошибок conntrack. Нужен /proc/net/stat/nf_conntrack либо conntrack -S с правами."
        )
    return out


def protocols():
    out = {}
    for fname in ("snmp", "netstat"):
        lines = read("/proc/net/" + fname).splitlines()
        for h, v in zip(lines[::2], lines[1::2]):
            head = h.split()
            if not head:
                continue
            for key, val in zip(head[1:], v.split()[1:]):
                k = head[0].rstrip(":") + "." + key
                if k in PROTO and val.isdigit():
                    out[k] = int(val)
    return out


def sockets():
    out = {}
    for line in read("/proc/net/sockstat").splitlines():
        w = line.split()
        if w and w[0] in ("TCP:", "UDP:"):
            for k, v in zip(w[1::2], w[2::2]):
                if v.isdigit():
                    out[w[0][:-1] + "." + k] = int(v)
    return out


def cpu():
    result = {}
    for line in read("/proc/stat").splitlines():
        f = line.split()
        if f and re.fullmatch(r"cpu\d+", f[0]) and len(f) >= 9:
            n = list(map(int, f[1:9]))
            result[int(f[0][3:])] = (sum(n), n[3] + n[4], n[5], n[6], n[7])
    return result


def softnet():
    out = {}
    for i, line in enumerate(read("/proc/net/softnet_stat").splitlines()):
        f = line.split()
        if len(f) < 3:
            continue
        idx = int(f[12], 16) if len(f) >= 13 else i
        for off, k in [
            (0, "processed"),
            (1, "drop"),
            (2, "squeeze"),
            (10, "flow_limit"),
        ]:
            if off < len(f):
                out["cpu%d.%s" % (idx, k)] = int(f[off], 16)
    return out


def irq(dev):
    out = {}
    lines = read("/proc/interrupts").splitlines()
    if lines:
        n = len(lines[0].split())
        for line in lines[1:]:
            w = line.split()
            if dev not in line or len(w) < n + 2 or not w[0][:-1].isdigit():
                continue
            if all(x.isdigit() for x in w[1 : n + 1]):
                out["irq." + w[0][:-1]] = sum(map(int, w[1 : n + 1]))
    for line in read("/proc/softirqs").splitlines():
        w = line.split()
        if w and w[0] in ("NET_RX:", "NET_TX:"):
            out.update({w[0][:-1] + "." + str(i): int(x) for i, x in enumerate(w[1:])})
    return out


def nicstats(dev):
    got = {}
    data = run("ethtool", "-S", dev)
    for k, v in re.findall(r"^\s*([\w.:-]+):\s*(\d+)\s*$", data, re.M):
        if re.search(
            r"drop|discard|err|fault|fail|miss|buf|over|alloc|pause|timeout|reset|crc|xdp|stall|busy|packets|pkts|fcs|loss",
            k,
            re.I,
        ):
            got[k] = int(v)
    return got


def diff(a, b):
    return {k: b[k] - v for k, v in a.items() if k in b and b[k] >= v}


def sample(dev):
    base = NET / dev
    vals = {k: number(base / "statistics" / k) for k in FIELDS}
    vals["link_changes"] = number(base / "carrier_changes")
    vals.update(ctstats())
    vals.update(protocols())
    levels = {
        "ct.count": number(CT / "nf_conntrack_count"),
        "ct.max": number(CT / "nf_conntrack_max"),
        "carrier": number(base / "carrier"),
        **sockets(),
    }
    mem = read("/proc/meminfo")
    for k, v in re.findall(
        r"^(MemAvailable|SwapFree|Slab|SUnreclaim):\s+(\d+)", mem, re.M
    ):
        levels[k + "_kB"] = int(v)
    return (
        time.monotonic(),
        {k: v for k, v in vals.items() if v is not None},
        {k: v for k, v in levels.items() if v is not None},
        cpu(),
        softnet(),
    )


def top(vals, n=6):
    return dict(sorted(((k, v) for k, v in vals.items() if v), key=lambda p: -p[1])[:n])


def compact(vals):
    return " ".join("%s=%s" % (k, v) for k, v in vals.items()) or "—"


EVENTS = {
    "conntrack full": r"nf_conntrack.*table full",
    "NETDEV WATCHDOG": r"netdev watchdog|transmit queue.*timed out|tx timeout",
    "link down": r"link (?:is )?down|lost carrier",
    "link up": r"link (?:is )?up",
    "NIC reset": r"reset (?:adapter|controller)|resetting (?:adapter|controller)|detected tx unit hang",
    "kernel stall": r"soft lockup|hard lockup|rcu.*stall|hung task",
    "memory": r"out of memory|oom-kill|killed process|page allocation failure",
    "PCIe": r"pcie bus error|aer:.*error",
    "SYN backlog": r"possible syn flooding|syn flood on port",
    "socket memory": r"out of socket memory|tcp:.*memory pressure",
    "network backlog": r"net_ratelimit|neighbour table overflow|neighbor table overflow",
}


def kernel_events(log, hours):
    log(
        "\nСобытия ядра за %d ч текущей загрузки. Только время и категория, без текста сообщений."
        % hours
    )
    if not shutil.which("journalctl") or not run(
        "journalctl", "-k", "-n", "1", "--no-pager", "-q", quiet=True
    ):
        WARN.add("Журнал ядра недоступен")
        return
    expr = "|".join(EVENTS.values())
    try:
        p = subprocess.run(
            [
                "journalctl",
                "-k",
                "-q",
                "--utc",
                "--no-pager",
                "--since",
                "-%dh" % hours,
                "-n",
                "500",
                "-o",
                "short-iso",
                "--case-sensitive=no",
                "-g",
                expr,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=12,
            text=True,
            errors="replace",
        )
    except (OSError, subprocess.TimeoutExpired):
        WARN.add("Не удалось прочитать журнал ядра")
        return
    if p.returncode not in (0, 1):
        WARN.add("Ошибка чтения журнала ядра")
        return
    counts = collections.Counter()
    for line in p.stdout.splitlines():
        stamp = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d)", line)
        for k, r in EVENTS.items():
            if stamp and re.search(r, line, re.I):
                counts[stamp[1] + "Z " + k] += 1
                break
    if p.returncode or not counts:
        log("Совпадений не получено либо фильтр journalctl недоступен.")
    for key, n in counts.items():
        log(key + " x" + str(n))
    if len(p.stdout.splitlines()) >= 500:
        log("Показано не более 500 последних событий.")


def ring_info(dev, flag):
    # linux/ethtool.h: two fixed-size GETs, no SET opcode or variable-length payload.
    try:
        import ctypes
        import fcntl

        op, fields = {
            "-g": (0x10, ("RX", "RX-mini", "RX-jumbo", "TX")),
            "-l": (0x3C, ("RX", "TX", "Other", "Combined")),
        }[flag]
        values = (ctypes.c_uint32 * 9)(op)
        ifreq = struct.pack("@16sP", os.fsencode(dev), ctypes.addressof(values)).ljust(
            40, b"\0"
        )
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            fcntl.ioctl(sock.fileno(), 0x8946, ifreq)
        if not any(values[1:]):
            return ""
        return "current/max " + " ".join(
            "%s=%d/%d" % (label, values[i + 5], values[i + 1])
            for i, label in enumerate(fields)
        )
    except (OSError, ImportError):
        return ""


def header(log, dev):
    base = NET / dev
    log(
        "UX Cloud · проверка сети "
        + VERSION
        + " · "
        + utc()
        + " · Linux "
        + platform.release()
    )
    log(
        "Все времена UTC. Системные счётчики относятся ко всему хосту/сетевому пространству."
    )
    driver_path = base / "device/driver"
    if driver_path.is_symlink():
        log("Драйвер " + driver_path.resolve().name)
    if shutil.which("systemctl"):
        log(
            "irqbalance "
            + (
                run("systemctl", "is-active", "irqbalance", quiet=True, timeout=2)
                or "не активен или неизвестно"
            )
        )
    if shutil.which("ethtool"):
        # Never include the raw RSS hash key or the raw indirection table in the report.
        rss = run("ethtool", "-x", dev, quiet=True)
        weights = collections.Counter()
        for row in rss.splitlines():
            if re.fullmatch(r"\s*\d+:([ \t]+\d+)+\s*", row):
                weights.update(row.split(":")[1].split())
        if weights:
            log("RSS распределение по очередям " + compact(dict(weights)))
    log("Интерфейс " + dev + " · uptime s " + read("/proc/uptime").split(" ")[0])
    log(
        compact(
            {
                k: read(base / k) or "?"
                for k in (
                    "operstate",
                    "carrier",
                    "speed",
                    "duplex",
                    "mtu",
                    "tx_queue_len",
                    "device/numa_node",
                )
            }
        )
    )
    log(
        "RX queues %d TX queues %d"
        % (
            len(list((base / "queues").glob("rx-*"))),
            len(list((base / "queues").glob("tx-*"))),
        )
    )
    lowers = [p.name[6:] for p in base.glob("lower_*")]
    if lowers:
        log("Нижележащие интерфейсы " + ", ".join(lowers))
        WARN.add("Счётчики физического порта нужно проверять отдельно через --iface")
    if os.geteuid() != 0:
        WARN.add("Без sudo некоторые аппаратные метрики и журнал могут быть недоступны")
    for flag, label in (("-g", "Размер колец"), ("-l", "Каналы")):
        info = ring_info(dev, flag)
        if not info and shutil.which("ethtool"):
            info = run("ethtool", flag, dev)
        log(label + " " + (info or "недоступно"))
        if not info:
            WARN.add(label + " не удалось прочитать на " + dev)
    if not shutil.which("ethtool"):
        WARN.add("ethtool не установлен. Команды драйвера -S, -k, -a и -c пропущены")
    else:
        for flag, pattern in (
            ("-i", r"driver:|version:|firmware-version:"),
            ("-c", r"Adaptive RX|rx-usecs|tx-usecs|rx-frames|tx-frames"),
            ("-a", r"Autonegotiate|RX|TX"),
            (
                "-k",
                r"(?:generic|tcp|large|rx|tx|ntuple|receive)-.*(?:offload|hashing|checksumming|filtering)",
            ),
        ):
            data = run("ethtool", flag, dev)
            log(
                "ethtool "
                + flag
                + "   "
                + " | ".join(
                    x.strip() for x in data.splitlines() if re.match(pattern, x.strip())
                )
            )
    if shutil.which("tc"):
        data = run("tc", "-s", "qdisc", "show", "dev", dev)
        log(
            "qdisc "
            + compact(
                dict(collections.Counter(re.findall(r"^qdisc (\S+)", data, re.M)))
            )
        )
    for section, keys in {
        "core": "netdev_max_backlog netdev_budget netdev_budget_usecs somaxconn rmem_max wmem_max",
        "netfilter": "nf_conntrack_buckets nf_conntrack_tcp_timeout_established nf_conntrack_udp_timeout nf_conntrack_udp_timeout_stream",
        "ipv4": "tcp_max_syn_backlog tcp_syncookies ip_local_port_range tcp_max_tw_buckets tcp_fin_timeout ip_forward conf/all/rp_filter conf/"
        + dev
        + "/rp_filter",
    }.items():
        log(
            compact(
                {
                    k: read("/proc/sys/net/" + section + "/" + k) or "?"
                    for k in keys.split()
                }
            )
        )
    log(
        "RAM kB "
        + compact(
            dict(
                re.findall(
                    r"^(MemTotal|SwapTotal):\s+(\d+)", read("/proc/meminfo"), re.M
                )
            )
        )
    )
    log("CPU logical " + str(os.cpu_count()))
    log(
        "RPS, число очередей с ненулевой маской "
        + str(
            sum(
                bool(re.search("[1-9a-f]", read(p)))
                for p in (base / "queues").glob("rx-*/rps_cpus")
            )
        )
    )


def qdisc(dev):
    if not shutil.which("tc"):
        WARN.add("tc недоступен")
        return {}
    s = run("tc", "-s", "qdisc", "show", "dev", dev)
    res = {}
    for part in re.split(r"(?m)^qdisc ", s)[1:]:
        desc = part.splitlines()[0].split()
        if len(desc) < 2:
            continue
        key = (
            desc[0]
            + "."
            + desc[1]
            + ("." + desc[desc.index("parent") + 1] if "parent" in desc else "")
        )
        for field, v in re.findall(r"(dropped|overlimits|requeues) (\d+)", part):
            res[key + "." + field] = int(v)
    return res


def sources(dev):
    out = []
    for row in run(
        "ip", "-o", "-4", "addr", "show", "dev", dev, "scope", "global"
    ).splitlines():
        bits = row.split()
        if len(bits) >= 4:
            try:
                out.append(str(ipaddress.IPv4Interface(bits[3]).ip))
            except ValueError:
                pass
    return out


def route(log, dev, src, tag, dst):
    data = run("ip", "-4", "route", "get", dst, "from", src, quiet=True)
    fields = dict(re.findall(r"\b(dev|table|mtu|via)\s+([A-Za-z0-9._:-]+)", data))
    log("route %s → %s %s" % (tag, dst, compact(fields) if fields else "недоступно"))
    if fields.get("dev") and fields["dev"] != dev:
        WARN.add(tag + " выходит через другой интерфейс, проверьте маршрутизацию")
    try:
        gw = ipaddress.IPv4Address(fields.get("via", ""))
        if not (gw.is_loopback or gw.is_multicast or gw.is_unspecified):
            return str(gw)
    except ValueError:
        pass
    return None


def compare(log, srcs, gateways, dst_ip):
    if not shutil.which("ping"):
        WARN.add("ping не установлен, сравнение ICMP пропущено")
        return
    for i, src in enumerate(srcs):
        tag = "src%d" % (i + 1)
        for dst in dict.fromkeys((gateways.get(src), dst_ip)):
            if not dst:
                continue
            try:
                packet = subprocess.run(
                    [
                        "ping",
                        "-4",
                        "-n",
                        "-I",
                        src,
                        "-c",
                        "3",
                        "-i",
                        "0.4",
                        "-W",
                        "2",
                        dst,
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    timeout=5,
                )
                match = re.search(
                    r"(\d+) packets transmitted, (\d+) received", packet.stdout
                )
                result = (match[2] + "/" + match[1]) if match else "нет замера"
            except (OSError, subprocess.TimeoutExpired):
                result = "нет замера"
            log(utc() + " ICMP " + tag + " → " + dst + " " + result)


def resolve_target(log):
    # Only upon explicit --https. Two TLS handshakes, no HTTP body or credentials.
    try:
        dst = socket.getaddrinfo("ux.cloud", 443, socket.AF_INET, socket.SOCK_STREAM)[
            0
        ][4]
        if (
            not ipaddress.ip_address(dst[0]).is_global
            or ipaddress.ip_address(dst[0]).is_multicast
        ):
            raise ValueError()
        return dst
    except (OSError, ValueError):
        log("DNS ux.cloud не вернул доступный публичный IPv4")
        return None


def https(log, srcs, dst):
    try:
        ctx = ssl.create_default_context()
    except (OSError, ValueError):
        log("TLS ux.cloud недоступен, проверьте DNS и хранилище CA")
        return
    for i, src in enumerate(srcs):
        state = "TCP"
        t = time.monotonic()
        try:
            with socket.create_connection(dst, timeout=4, source_address=(src, 0)) as s:
                state = "TLS"
                with ctx.wrap_socket(s, server_hostname="ux.cloud") as tls:
                    result = str(tls.version()) + " OK"
        except OSError as exc:
            result = state + " " + type(exc).__name__ + " errno=" + str(exc.errno)
        tag = "src%d" % (i + 1)
        log(
            "%s %s → ux.cloud:443 (%s) %s %.0fms"
            % (utc(), tag, dst[0], result, (time.monotonic() - t) * 1000)
        )


def peaks(old, new):
    result = {}
    for i, prev in old.items():
        if i not in new:
            continue
        total, idle, hard, soft, steal = [x - y for x, y in zip(new[i], prev)]
        if total <= 0:
            continue
        for key, v in (
            ("busy", total - idle - steal),
            ("softirq", soft),
            ("irq", hard),
            ("steal", steal),
        ):
            if v >= 0 and (key not in result or result[key][0] < 100 * v / total):
                result[key] = (100 * v / total, i)
    return result


def analyze(s0, s1):
    t0, c0, g0, p0, n0 = s0
    t1, c1, g1, p1, n1 = s1
    delta = diff(c0, c1)
    elapsed = max(0.001, t1 - t0)
    rates = {}
    for name in ("rx", "tx"):
        if name + "_bytes" in delta:
            rates[name + "_Gbps"] = round(delta[name + "_bytes"] * 8 / elapsed / 1e9, 4)
        if name + "_packets" in delta:
            rates[name + "_pps"] = round(delta[name + "_packets"] / elapsed)
    if g1.get("ct.max") and "ct.count" in g1:
        rates["ct_pct"] = round(100 * g1["ct.count"] / g1["ct.max"], 2)
    soft = diff(n0, n1)
    for k in ("drop", "squeeze", "flow_limit"):
        if soft:
            delta["softnet." + k] = sum(
                v for key, v in soft.items() if key.endswith("." + k)
            )
    return rates, delta, peaks(p0, p1)


def warnings(totals, high, driver):
    notes = []

    def grew(*keys):
        return any(totals.get(k, 0) > 0 for k in keys)

    if grew("ct.drop", "ct.early_drop"):
        notes.append(
            "Conntrack сбрасывал пакеты или досрочно удалял записи. Сопоставьте время с ct_pct и сообщениями table full."
        )
    if high.get("ct_pct", 0) >= 90:
        notes.append(
            "Пик conntrack ≥90% от max. Это сигнал о запасе ёмкости, сам по себе не доказательство потерь."
        )
    if grew("ct.insert_failed"):
        notes.append(
            "Рос insert_failed. Проверьте конфликты записей и drop/early_drop, а также журнал."
        )
    if grew("rx_missed_errors", "rx_fifo_errors", "rx_over_errors") or any(
        re.search("no.?buf|missed|alloc.*fail", k, re.I) and v
        for k, v in driver.items()
    ):
        notes.append(
            "Есть признаки потерь на приёме. Сопоставьте аппаратные счётчики с RX-очередями, IRQ и softirq."
        )
    if grew("rx_crc_errors", "rx_frame_errors", "tx_carrier_errors", "link_changes"):
        notes.append(
            "Изменения линка или ошибки кадра. Сверьте порт коммутатора, CRC/FCS и время событий."
        )
    if grew("softnet.drop"):
        notes.append("Рос softnet drop. Ядро теряло пакеты при обработке очередей.")
    if grew("softnet.squeeze"):
        notes.append(
            "Срабатывал лимит обработки softnet. Без роста drop это не доказывает потери."
        )
    if grew("TcpExt.ListenOverflows", "TcpExt.ListenDrops", "TcpExt.TCPReqQFullDrop"):
        notes.append("Росли счётчики переполнения или сброса входящих TCP-подключений.")
    if grew("Udp.RcvbufErrors", "Udp.SndbufErrors"):
        notes.append("Росли ошибки буфера UDP.")
    if grew("rx_dropped", "tx_dropped", "tx_errors", "rx_errors"):
        notes.append(
            "Росли ошибки или потери интерфейса. См. дельты по драйверу и qdisc."
        )
    return notes


def stop(*unused):
    global STOP
    STOP = True


def collect(log, args):
    dev = args.iface
    header(log, dev)
    ips = sources(dev)
    srcs = args.source or ips[:2]
    if any(src not in ips for src in srcs):
        raise SystemExit("Выбранный IPv4 отсутствует на данном интерфейсе.")
    dst = None
    gateways = {}
    log("Число правил IPv4 " + str(len(run("ip", "-4", "rule", "show").splitlines())))
    log(
        "Маршрут по умолчанию "
        + compact(
            dict(
                re.findall(
                    r"\b(dev|via|metric)\s+([A-Za-z0-9._:-]+)",
                    run("ip", "-4", "route", "show", "default", "dev", dev),
                )
            )
        )
    )
    log("Адресов IPv4 scope global на интерфейсе " + str(len(ips)))
    if not srcs:
        WARN.add(
            "На выбранном порту нет адресов IPv4 либо нет ip. Проверьте выбор интерфейса."
        )
    if srcs and (args.https or args.check):
        dst = resolve_target(log)
        if dst:
            for i, src in enumerate(srcs, 1):
                gateways[src] = route(log, dev, src, "src%d" % i, dst[0])
            https(log, srcs, dst)
    hw = nicstats(dev) if shutil.which("ethtool") else {}
    first_hw = hw
    interrupts = irq(dev)
    queues = qdisc(dev)
    start = prev = sample(dev)
    if "rx_bytes" not in start[1]:
        WARN.add("Нет счётчиков интерфейса")
    if not start[4]:
        WARN.add("Нет softnet_stat")
    if not start[2].get("ct.max") or "ct.count" not in start[2]:
        WARN.add("Заполнение conntrack неизвестно")
    if not hw:
        WARN.add("Статистика драйвера недоступна")
    log("\nНачальные значения " + compact(start[2]))
    log("Накопленные до начала замера " + compact(start[1]))
    log(
        "Ненулевые начальные ошибки драйвера "
        + compact(
            {k: v for k, v in hw.items() if v and not re.search("packet|pkts", k, re.I)}
        )
    )
    log(
        "\nВременной ряд. Δ за интервал, CPU в %, @номер ядра, ~1 с. Строки NIC покрывают отдельные интервалы около 5 с."
    )
    end = start[0] + args.seconds
    next_at = start[0] + 1
    next_hw = start[0] + 5
    totals = collections.Counter()
    driver = collections.Counter()
    high = {}
    minmem = None
    lowcarrier = 0
    if start[2].get("ct.max") and "ct.count" in start[2]:
        high["ct_pct"] = round(100 * start[2]["ct.count"] / start[2]["ct.max"], 2)
    idx = 0
    while prev[0] < end and not STOP:
        time.sleep(max(0, min(next_at, end) - time.monotonic()))
        if not (NET / dev).exists():
            WARN.add("Интерфейс исчез в процессе диагностики")
            break
        cur = sample(dev)
        idx += 1
        elapsed = cur[0] - prev[0]
        if elapsed > 2.5:
            WARN.add("Есть паузы между замерами более 2.5 с")
        if any(cur[1].get(k, v) < v for k, v in prev[1].items()):
            WARN.add("Обнаружен сброс счётчика. Уменьшения исключены из дельт.")
        if set(cur[1]) != set(prev[1]):
            WARN.add("Состав счётчиков изменялся")
        rates, d, cpu_max = analyze(prev, cur)
        totals.update(d)
        for k, v in list(rates.items()) + [
            (k + "%", round(v[0], 1)) for k, v in cpu_max.items()
        ]:
            high[k] = max(high.get(k, 0), v)
        g = cur[2]
        if g.get("carrier") == 0:
            lowcarrier += 1
        if "MemAvailable_kB" in g:
            minmem = min(
                minmem if minmem is not None else g["MemAvailable_kB"],
                g["MemAvailable_kB"],
            )
        ct = str(g.get("ct.count", "?")) + "/" + str(g.get("ct.max", "?"))
        cp = " ".join("%s=%.1f@%d" % (k, *v) for k, v in cpu_max.items())
        ds = {
            k: v
            for k, v in d.items()
            if v and k not in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets")
        }
        log(
            "%s dt=%.2f %s ct=%s TCP=%s tw=%s link=%s %s Δ %s"
            % (
                utc(),
                elapsed,
                compact(rates),
                ct,
                g.get("TCP.inuse", "?"),
                g.get("TCP.tw", "?"),
                g.get("carrier", "?"),
                cp,
                compact(ds),
            )
        )
        if hw and (cur[0] >= next_hw or cur[0] >= end or STOP):
            new = nicstats(dev)
            if new:
                if any(new.get(k, v) < v for k, v in hw.items()):
                    WARN.add("Сброс счётчика драйвера во время наблюдения")
                changes = diff(hw, new)
                driver.update(changes)
                hw = new
                bad = {
                    k: v
                    for k, v in changes.items()
                    if v
                    and re.search(
                        "drop|err|fail|miss|buf|over|reset|timeout|discard|pause|stall",
                        k,
                        re.I,
                    )
                }
                log("NIC Δ " + compact(bad))
            else:
                WARN.add("Пробел в статистике драйвера")
            next_hw = cur[0] + 5
        if idx == 1 or idx % 10 == 0 or cur[0] >= end:
            print(
                "%s  %d/%d с  RX %s  TX %s Гбит/с  conntrack %s"
                % (
                    utc(),
                    round(cur[0] - start[0]),
                    args.seconds,
                    rates.get("rx_Gbps", "?"),
                    rates.get("tx_Gbps", "?"),
                    ct,
                ),
                flush=True,
            )
        prev = cur
        next_at = max(next_at + 1, time.monotonic() + 0.05)
    log("\nИТОГ " + utc() + " · %.2f с · %d замеров" % (prev[0] - start[0], idx))
    if STOP:
        WARN.add("Замер прерван, сохранены доступные данные")
    log("Пики " + compact(high))
    log("Минимум MemAvailable kB %s · точек без carrier %d" % (minmem, lowcarrier))
    log("Конечные уровни " + compact(prev[2]))
    log("Δ хост и интерфейс " + compact(dict(totals)))
    soft = diff(start[4], prev[4])
    for name in ("processed", "drop", "squeeze", "flow_limit"):
        log(
            "Δ softnet "
            + name
            + " "
            + compact(
                top({k: v for k, v in soft.items() if k.endswith("." + name)}, 12)
            )
        )
    ints = diff(interrupts, irq(dev))
    for name in ("NET_RX.", "NET_TX.", "irq."):
        log(
            "Δ "
            + name
            + " "
            + compact(top({k: v for k, v in ints.items() if k.startswith(name)}, 12))
        )
    log("Δ qdisc " + compact({k: v for k, v in diff(queues, qdisc(dev)).items() if v}))
    if first_hw:
        log(
            "Δ драйвер и очереди "
            + compact({k: v for k, v in sorted(driver.items()) if v})
        )
    log("Наблюдения")
    notes = warnings(totals, high, driver)
    if lowcarrier:
        notes.append("Во время наблюдения интерфейс терял линк либо был отключён.")
    for note in notes:
        log("* " + note)
    if not notes:
        log(
            "В доступных метриках за интервал автоматические правила не выявили явных признаков перегрузки. Это не исключает сбой до замера или вне хоста."
        )
    if dst and args.check and not STOP:
        compare(log, srcs, gateways, dst[0])
    if dst and not STOP:
        https(log, srcs, dst)
    kernel_events(log, args.hours)
    if WARN:
        log("\nОграничения данных")
        for reason in sorted(WARN):
            log("* " + reason)
    log("Конец " + utc())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--background",
        action="store_true",
        help="Сразу вернуть консоль, сохранить отчёт в фоне",
    )
    parser.add_argument(
        "--iface", help="Интерфейс. По умолчанию определяется автоматически"
    )
    parser.add_argument(
        "--seconds", type=int, default=90, help="Длительность наблюдения, 1–3600 c"
    )
    parser.add_argument(
        "--hours",
        type=int,
        default=24,
        help="Глубина поиска событий ядра в часах, 1–168",
    )
    parser.add_argument(
        "--https",
        action="store_true",
        help="Проверить исходящий TCP и TLS к ux.cloud:443 с двух локальных IPv4",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Включить --https и сравнить ICMP до шлюза и ux.cloud",
    )
    parser.add_argument(
        "--source",
        action="append",
        help="Локальный IPv4 для проверки. Можно указать дважды",
    )
    args = parser.parse_args()
    if args.source and (
        len(args.source) > 2 or len(set(args.source)) != len(args.source)
    ):
        parser.error("Укажите один или два разных локальных IPv4")
    if not NET.is_dir():
        parser.error("Нужен Linux с /proc и /sys")
    if not 1 <= args.seconds <= 3600 or not 1 <= args.hours <= 168:
        parser.error("Проверьте --seconds и --hours")
    args.iface = args.iface or detect()
    if (
        not args.iface
        or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.:-]{0,14}", args.iface)
        or args.iface not in [p.name for p in NET.iterdir()]
    ):
        parser.error(
            "Интерфейс не найден, укажите --iface из списка "
            + ", ".join(p.name for p in NET.iterdir())
        )
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, stop)
    fd, path = tempfile.mkstemp(prefix="ux-netcheck-", suffix=".txt", dir="/tmp")
    with os.fdopen(fd, "w", encoding="utf-8", buffering=1) as f:
        print("Проверяю " + args.iface + ". Отчёт " + path, flush=True)
        if args.background:
            signal.signal(signal.SIGHUP, signal.SIG_IGN)
            if os.fork():
                return
            os.setsid()
            with open(os.devnull, "r+b", buffering=0) as null:
                for std in (0, 1, 2):
                    os.dup2(null.fileno(), std)
        try:
            collect(lambda line: print(line, file=f), args)
        except Exception as exc:
            print("Прервано. Внутренняя ошибка " + type(exc).__name__, file=f)
            raise
        finally:
            if (
                os.getuid() == 0
                and os.getenv("SUDO_UID", "").isdigit()
                and os.getenv("SUDO_GID", "").isdigit()
            ):
                os.fchown(
                    f.fileno(), int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"])
                )
    print("Готово. Передайте инженеру только файл " + path)


if __name__ == "__main__":
    main()
