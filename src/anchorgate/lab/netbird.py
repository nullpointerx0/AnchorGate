"""Resolve the local route to an explicitly configured NetBird lab peer."""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import subprocess
import sys

import psutil

NETBIRD_GATEWAY_ENV = "ANCHORGATE_NETBIRD_GATEWAY"
NETBIRD_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")
NETBIRD_INTERFACE = re.compile(r"(?:wt0|netbird[0-9]*)", re.IGNORECASE)


def is_netbird_ipv4(value: str) -> bool:
    try:
        return ipaddress.IPv4Address(value) in NETBIRD_NETWORK
    except ValueError:
        return False


def _route_interface(address: ipaddress.IPv4Address) -> str:
    if sys.platform == "linux":
        output = subprocess.check_output(
            ["ip", "-j", "-4", "route", "get", str(address)], text=True, timeout=5
        )
        routes = json.loads(output)
        return routes[0]["dev"] if len(routes) == 1 else ""
    if sys.platform == "win32":
        # The caller has already parsed the interpolated value as a literal IPv4.
        command = (
            "$ErrorActionPreference='Stop'; "
            f"$route=Find-NetRoute -RemoteIPAddress '{address}' | Where-Object IPAddress; "
            "if (@($route).Count -eq 1) { "
            "$adapter=Get-NetAdapter -InterfaceIndex $route.InterfaceIndex; "
            "if ($adapter.InterfaceDescription -match 'NetBird|WireGuard' "
            "-and $adapter.InterfaceDescription -notmatch 'Tailscale|Twingate') { $adapter.Name } }"
        )
        return subprocess.check_output(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
            text=True, timeout=10,
        ).strip()
    return ""


def validate_netbird_route(address: ipaddress.IPv4Address) -> None:
    interfaces = psutil.net_if_addrs()
    ipv4 = {
        name: {entry.address for entry in entries if entry.family == socket.AF_INET}
        for name, entries in interfaces.items()
    }
    if any(str(address) in addresses for addresses in ipv4.values()):
        raise ValueError("NetBird gateway cannot be an address of this device")
    try:
        name = _route_interface(address)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        raise ValueError("cannot resolve the route to the configured NetBird gateway") from exc
    stats = psutil.net_if_stats()
    if (
        not NETBIRD_INTERFACE.fullmatch(name)
        or name not in stats
        or not stats[name].isup
        or not any(ipaddress.IPv4Address(ip) in NETBIRD_NETWORK for ip in ipv4.get(name, ()))
    ):
        raise ValueError("configured NetBird gateway must route through an active NetBird interface")
    try:
        status = json.loads(subprocess.check_output(
            ["netbird", "status", "--json"], text=True, timeout=10
        ))
        peers = status["peers"]["details"] or []
        known = any(peer["netbirdIp"].split("/", 1)[0] == str(address) for peer in peers)
        local = status["netbirdIp"].split("/", 1)[0]
    except (OSError, ValueError, KeyError, AttributeError, TypeError, subprocess.SubprocessError) as exc:
        raise ValueError("cannot read the local NetBird peer list") from exc
    if local not in ipv4[name] or not known:
        raise ValueError("configured NetBird gateway is absent from the local NetBird peer list")
