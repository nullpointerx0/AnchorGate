"""Network setup for the Docker lab, in Python (pyroute2) so no iproute2 is needed.

gateway: find the lab/wan interfaces by IP, enable forwarding, add NAT, return the lab iface.
         With dnat_to set (Docker lab), TCP 443 arriving on the lab side is forwarded to that
         server. This is needed because Docker (28+) drops packets on one bridge that are
         addressed to a container on another bridge, so plain default-route forwarding fails.
client:  point the default route at the gateway (for setups without that Docker rule).
"""

from __future__ import annotations

import socket
import subprocess
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path


DEMO_LAB = IPv4Network("172.30.0.0/24")
DEMO_GATEWAY = "172.30.0.2"
DEMO_HOSTNAME = "host.docker.internal"


def iface_for_ip(ip: str) -> str:
    from pyroute2 import IPRoute

    with IPRoute() as ipr:
        for a in ipr.get_addr(family=2):
            if a.get_attr("IFA_ADDRESS") == ip:
                return ipr.get_links(a["index"])[0].get_attr("IFLA_IFNAME")
    raise SystemExit(f"no interface has address {ip}")


def _iptables_ensure(table: str, chain: str, rule: list[str]) -> None:
    if subprocess.run(["iptables", "-t", table, "-C", chain, *rule], capture_output=True).returncode != 0:
        subprocess.run(["iptables", "-t", table, "-A", chain, *rule], check=True)


def setup_gateway(lab_ip: str, wan_ip: str, dnat_to: str | None = None, dnat_ports: tuple[int, ...] = (443,)) -> str:
    lab, wan = iface_for_ip(lab_ip), iface_for_ip(wan_ip)
    try:
        Path("/proc/sys/net/ipv4/ip_forward").write_text("1\n")
    except OSError:
        pass  # set via compose sysctls; read-only here is fine if already 1
    if Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() != "1":
        raise SystemExit("IP forwarding is off; set sysctl net.ipv4.ip_forward=1")
    _iptables_ensure("nat", "POSTROUTING", ["-o", wan, "-j", "MASQUERADE"])
    if dnat_to:
        for port in dnat_ports:
            _iptables_ensure("nat", "PREROUTING", ["-i", lab, "-p", "tcp", "--dport", str(port), "-j", "DNAT", "--to-destination", f"{dnat_to}:{port}"])
    extra = f", tcp {list(dnat_ports)} -> {dnat_to}" if dnat_to else ""
    print(f"[gateway] lab={lab} ({lab_ip}) wan={wan} ({wan_ip}) forwarding+NAT on{extra}", flush=True)
    return lab


def demo_firewall_plan(
    lab: str, wan: str, wan_ip: str, host_ip: str,
) -> tuple[dict[str, str], dict[str, list[str]]]:
    """Render restore tables for the dedicated demo container's network namespace."""
    mapped = f"--ctorigdst {DEMO_GATEWAY} --ctorigdstport 11434"
    conn = "-m conntrack --ctstate"
    policy = ":INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT DROP [0:0]"
    tables = {
        "ipv4": f"""*filter
{policy}
-A INPUT -i lo -j ACCEPT
-A OUTPUT -o lo -j ACCEPT
-A INPUT -i {lab} -s {DEMO_LAB} -d {DEMO_GATEWAY} -p tcp -m multiport --dports 18080,8080 {conn} NEW,ESTABLISHED -j ACCEPT
-A OUTPUT -o {lab} -s {DEMO_GATEWAY} -d {DEMO_LAB} -p tcp -m multiport --sports 18080,8080 {conn} ESTABLISHED -j ACCEPT
-A INPUT -i {wan} -d {wan_ip} -p tcp --dport 8080 {conn} NEW,ESTABLISHED -j ACCEPT
-A OUTPUT -o {wan} -s {wan_ip} -p tcp --sport 8080 {conn} ESTABLISHED -j ACCEPT
-A FORWARD -i {lab} -o {wan} -s {DEMO_LAB} -d {host_ip} -p tcp --dport 11434 {conn} NEW,ESTABLISHED --ctdir ORIGINAL {mapped} -j ACCEPT
-A FORWARD -i {wan} -o {lab} -s {host_ip} -d {DEMO_LAB} -p tcp --sport 11434 {conn} ESTABLISHED --ctdir REPLY {mapped} -j ACCEPT
-A OUTPUT -o {wan} -d {host_ip} -p tcp --dport 11434 {conn} NEW,ESTABLISHED --ctdir ORIGINAL {mapped} -j ACCEPT
-A INPUT -i {wan} -s {host_ip} -p tcp --sport 11434 {conn} ESTABLISHED --ctdir REPLY {mapped} -j ACCEPT
COMMIT
""",
        "ipv6": f"*filter\n{policy}\nCOMMIT\n",
        "nat": f"""*nat
:ANCHORGATE_DEMO_DNAT - [0:0]
:ANCHORGATE_DEMO_SNAT - [0:0]
-A ANCHORGATE_DEMO_DNAT -p tcp -j DNAT --to-destination {host_ip}:11434
-A ANCHORGATE_DEMO_SNAT -j MASQUERADE
COMMIT
""",
    }
    hooks = {
        "PREROUTING": ["-i", lab, "-d", DEMO_GATEWAY, "-p", "tcp", "--dport", "11434",
                       "-j", "ANCHORGATE_DEMO_DNAT"],
        "OUTPUT": ["-d", DEMO_GATEWAY, "-p", "tcp", "--dport", "11434",
                   "-j", "ANCHORGATE_DEMO_DNAT"],
        "POSTROUTING": ["-o", wan, "-p", "tcp", "--dport", "11434",
                        "-m", "conntrack", "--ctorigdst", DEMO_GATEWAY, "--ctorigdstport", "11434",
                        "-j", "ANCHORGATE_DEMO_SNAT"],
    }
    return tables, hooks


def _apply_demo_firewall(lab: str, wan: str, wan_ip: str, host_ip: str) -> None:
    tables, hooks = demo_firewall_plan(lab, wan, wan_ip, host_ip)
    # Keep the Docker-owned DNS chains. Only these two NAT chains belong to us.
    for command, rules in (
        (["iptables-restore", "--wait", "5"], tables["ipv4"]),
        (["ip6tables-restore", "--wait", "5"], tables["ipv6"]),
        (["iptables-restore", "--wait", "5", "--noflush"], tables["nat"]),
    ):
        _run_firewall(command, rules)
    for chain, match in hooks.items():
        command = ["iptables", "--wait", "5", "-t", "nat"]
        check = subprocess.run([*command, "-C", chain, *match], capture_output=True, text=True)
        if check.returncode != 0:
            _run_firewall([*command, "-I", chain, *match])


def _run_firewall(command: list[str], rules: str | None = None) -> None:
    result = subprocess.run(command, input=rules, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"{' '.join(command)} failed: {result.stderr.strip()}")


def setup_demo_gateway() -> tuple[str, str]:
    """Configure containment before any demo process starts; return lab iface and Ollama IP."""
    try:
        host_ip = socket.gethostbyname(DEMO_HOSTNAME)
    except OSError as exc:
        raise RuntimeError(f"cannot resolve {DEMO_HOSTNAME} to an IPv4 address: {exc}") from exc
    host = IPv4Address(host_ip)
    if host in DEMO_LAB or host.is_loopback or host.is_unspecified or host.is_multicast:
        raise RuntimeError(f"{DEMO_HOSTNAME} resolved to unusable Ollama address {host_ip}")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as route_probe:
        route_probe.connect((host_ip, 11434))  # Select the address without sending a packet.
        wan_ip = route_probe.getsockname()[0]
    lab, wan = iface_for_ip(DEMO_GATEWAY), iface_for_ip(wan_ip)
    if lab == wan or wan_ip == host_ip:
        raise RuntimeError(f"no distinct WAN interface for Ollama address {host_ip}")
    if Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() != "1":
        raise RuntimeError("IP forwarding is off; set net.ipv4.ip_forward=1 in Compose")
    _apply_demo_firewall(lab, wan, wan_ip, host_ip)
    print(f"[gateway] lab={lab} ({DEMO_GATEWAY}) wan={wan} ({wan_ip}) Ollama={host_ip}:11434", flush=True)
    return lab, host_ip


def setup_client(gateway_ip: str) -> None:
    from pyroute2 import IPRoute

    with IPRoute() as ipr:
        ipr.route("replace", dst="0.0.0.0/0", gateway=gateway_ip)
    print(f"[client] default route via {gateway_ip}", flush=True)
