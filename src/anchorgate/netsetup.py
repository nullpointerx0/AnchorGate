"""Network setup for the Docker lab, in Python (pyroute2) so no iproute2 is needed.

gateway: find the lab/wan interfaces by IP, enable forwarding, add NAT, return the lab iface.
         With dnat_to set (Docker lab), TCP 443 arriving on the lab side is forwarded to that
         server. This is needed because Docker (28+) drops packets on one bridge that are
         addressed to a container on another bridge, so plain default-route forwarding fails.
client:  point the default route at the gateway (for setups without that Docker rule).
"""

from __future__ import annotations

import subprocess
from pathlib import Path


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


def setup_client(gateway_ip: str) -> None:
    from pyroute2 import IPRoute

    with IPRoute() as ipr:
        ipr.route("replace", dst="0.0.0.0/0", gateway=gateway_ip)
    print(f"[client] default route via {gateway_ip}", flush=True)
