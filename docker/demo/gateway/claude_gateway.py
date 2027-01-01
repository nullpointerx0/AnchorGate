"""Relay TLS for the two Claude demo aliases without terminating TLS."""
from __future__ import annotations

import asyncio
import socket
import struct
import subprocess
import sys
from contextlib import AsyncExitStack
from ipaddress import IPv4Address

import dpkt
from pyroute2 import IPRoute

from anchorgate.config import DEMO_CLAUDE_CLIENT, DEMO_CLAUDE_HOSTS
from anchorgate.netsetup import DEMO_GATEWAY, _run_firewall, iface_for_ip


REFRESH_S = 60
CONNECT_S = 2
MAX_HELLO = 65536
CHAINS = {"INPUT": "AG_CLAUDE_IN", "OUTPUT": "AG_CLAUDE_OUT", "FORWARD": "AG_CLAUDE_FWD"}


def firewall_rules(lab: str, wan: str, wan_ip: str, candidates: set[str], ready: set[str]) -> str:
    """Allow only the Claude peer on lab-side aliases and resolved peers on WAN."""
    incoming, outgoing, forward = CHAINS.values()
    rules = ["*filter", *(f":{chain} - [0:0]" for chain in CHAINS.values()),
             f"-A {forward} -i {lab} -s {DEMO_CLAUDE_CLIENT} -j DROP",
             f"-A {incoming} -i {lab} -s {DEMO_CLAUDE_CLIENT} -d {DEMO_GATEWAY} -p tcp --dport 18080 -j DROP"]
    for alias in sorted(ready):
        rules.extend((
            f"-A {incoming} -i {lab} -s {DEMO_CLAUDE_CLIENT} -d {alias} -p tcp --dport 443 "
            "-m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT",
            f"-A {outgoing} -o {lab} -s {alias} -d {DEMO_CLAUDE_CLIENT} -p tcp --sport 443 "
            "-m conntrack --ctstate ESTABLISHED -j ACCEPT",
        ))
    for ip in sorted(candidates):
        rules.extend((
            f"-A {outgoing} -o {wan} -s {wan_ip} -d {ip} -p tcp --dport 443 "
            "-m conntrack --ctstate NEW,ESTABLISHED --ctdir ORIGINAL -j ACCEPT",
            f"-A {incoming} -i {wan} -s {ip} -d {wan_ip} -p tcp --sport 443 "
            "-m conntrack --ctstate ESTABLISHED --ctdir REPLY -j ACCEPT",
        ))
    return "\n".join([*rules, "COMMIT", ""])


def apply_rules(lab: str, wan: str, wan_ip: str, candidates: set[str], ready: set[str]) -> None:
    _run_firewall(["iptables-restore", "--wait", "5", "--noflush"],
                  firewall_rules(lab, wan, wan_ip, candidates, ready))


def install_hooks() -> None:
    command = ["iptables", "--wait", "5"]
    for builtin, chain in CHAINS.items():
        rule = [builtin, "-j", chain]
        if subprocess.run([*command, "-C", *rule], capture_output=True).returncode:
            _run_firewall([*command, "-I", *rule])


def is_public_ipv4(ip: str) -> bool:
    address = IPv4Address(ip)
    return address.is_global and not address.is_multicast


async def resolve_ipv4(host: str) -> tuple[str, ...]:
    loop = asyncio.get_running_loop()
    try:
        addresses = await asyncio.wait_for(loop.getaddrinfo(host, 443, family=socket.AF_INET,
                                                            type=socket.SOCK_STREAM), timeout=5)
    except (OSError, TimeoutError):
        return ()
    return tuple(sorted({row[4][0] for row in addresses if is_public_ipv4(row[4][0])}))


async def read_client_hello(reader: asyncio.StreamReader, host: str) -> bytes:
    """Read a bounded ClientHello before any upstream socket is opened."""
    wire = bytearray()
    handshake = bytearray()
    while len(wire) < MAX_HELLO:
        header = await reader.readexactly(5)
        size = int.from_bytes(header[3:], "big")
        if header[:2] != b"\x16\x03" or not 0 < size <= 16384 or len(wire) + 5 + size > MAX_HELLO:
            break
        record = await reader.readexactly(size)
        wire.extend(header + record)
        handshake.extend(record)
        if handshake[0] != 1:
            break
        if len(handshake) < 4:
            continue
        length = int.from_bytes(handshake[1:4], "big")
        if len(handshake) - 4 < length:
            continue
        hello = dpkt.ssl.TLSClientHello(bytes(handshake[4:4 + length]))
        names = [data for kind, data in getattr(hello, "extensions", []) if kind == 0]
        encoded = host.encode("ascii")
        expected = (len(encoded) + 3).to_bytes(2, "big") + b"\0" + len(encoded).to_bytes(2, "big") + encoded
        if len(names) == 1 and names[0].lower() == expected and len(handshake) == length + 4:
            return bytes(wire)
        break
    raise ValueError("ClientHello is missing the allowed server name")


async def pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    while data := await reader.read(65536):
        writer.write(data)
        await writer.drain()
    writer.write_eof()


async def connect(ip: str) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    return await asyncio.wait_for(asyncio.open_connection(ip, 443, family=socket.AF_INET), CONNECT_S)


async def reachable(ip: str) -> bool:
    try:
        _, writer = await connect(ip)
        writer.close()
        await writer.wait_closed()
    except (OSError, TimeoutError):
        return False
    return True


class ClaudeRelay:
    def __init__(self, lab: str, wan: str, wan_ip: str) -> None:
        self.lab, self.wan, self.wan_ip = lab, wan, wan_ip
        self.backends: dict[str, tuple[str, ...]] = {}
        self.status: dict[str, str] = {}
        self.clients = asyncio.Semaphore(32)

    async def refresh(self) -> None:
        while True:
            targets = dict(zip(DEMO_CLAUDE_HOSTS, await asyncio.gather(
                *(resolve_ipv4(host) for host in DEMO_CLAUDE_HOSTS.values()))))
            candidates = {ip for ips in targets.values() for ip in ips}
            previous = {alias for alias, ips in self.backends.items() if set(ips).intersection(targets[alias])}
            apply_rules(self.lab, self.wan, self.wan_ip, candidates, previous)
            probes = sorted(candidates)
            available = {ip for ip, ok in zip(probes, await asyncio.gather(*(reachable(ip) for ip in probes))) if ok}
            self.backends = {alias: tuple(ip for ip in ips if ip in available) for alias, ips in targets.items()}
            ready = {alias for alias, ips in self.backends.items() if ips}
            apply_rules(self.lab, self.wan, self.wan_ip, available, ready)
            for alias, host in DEMO_CLAUDE_HOSTS.items():
                state = "ready" if alias in ready else "closed (unreachable)" if targets[alias] else "closed (no usable IPv4 DNS result)"
                if self.status.get(alias) != state:
                    print(f"[claude-gateway] {host} {alias}:443 {state}", flush=True)
                self.status[alias] = state
            await asyncio.sleep(REFRESH_S)

    async def handle(self, reader: asyncio.StreamReader, client: asyncio.StreamWriter) -> None:
        upstream = None
        try:
            alias = client.get_extra_info("sockname")[0]
            if client.get_extra_info("peername")[0] != DEMO_CLAUDE_CLIENT or self.clients.locked():
                return
            async with self.clients:
                hello = await asyncio.wait_for(read_client_hello(reader, DEMO_CLAUDE_HOSTS[alias]), 5)
                for ip in self.backends.get(alias, ()):
                    try:
                        upstream_reader, upstream = await connect(ip)
                        break
                    except (OSError, TimeoutError):
                        continue
                if upstream is None:
                    return
                upstream.write(hello)
                await upstream.drain()
                try:
                    async with asyncio.TaskGroup() as relay:
                        relay.create_task(pipe(reader, upstream))
                        relay.create_task(pipe(upstream_reader, client))
                except* OSError:
                    pass
        except (OSError, ValueError, TimeoutError, EOFError, IndexError, struct.error, dpkt.UnpackError):
            pass
        finally:
            client.close()
            if upstream is not None:
                upstream.close()


def setup(lab: str, host_ip: str) -> tuple[str, str]:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as route:
        route.connect((host_ip, 11434))
        wan_ip = route.getsockname()[0]
    wan = iface_for_ip(wan_ip)
    apply_rules(lab, wan, wan_ip, set(), set())
    install_hooks()
    with IPRoute() as ipr:
        index, = ipr.link_lookup(ifname=lab)
        for alias in DEMO_CLAUDE_HOSTS:
            ipr.addr("replace", index=index, address=alias, prefixlen=32)
    return wan, wan_ip


async def run(lab: str, host_ip: str) -> None:
    wan, wan_ip = await asyncio.to_thread(setup, lab, host_ip)
    relay = ClaudeRelay(lab, wan, wan_ip)
    try:
        async with AsyncExitStack() as listeners:
            for alias in DEMO_CLAUDE_HOSTS:
                server = await asyncio.start_server(relay.handle, alias, 443, family=socket.AF_INET)
                await listeners.enter_async_context(server)
            print("[claude-gateway] relay ready (awaiting IPv4 DNS and connectivity)", flush=True)
            await relay.refresh()
    finally:
        apply_rules(lab, wan, wan_ip, set(), set())


if __name__ == "__main__":
    asyncio.run(run(*sys.argv[1:]))
