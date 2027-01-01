"""Local-only fixture for the opt-in Docker Claude smoke check."""
from __future__ import annotations

import asyncio
import ctypes
from contextlib import closing
from datetime import datetime, timedelta, timezone
import http.client
import os
from pathlib import Path
import socket
import ssl
import sys


HOSTS = {"api.anthropic.com": "172.30.0.21", "platform.claude.com": "172.30.0.22"}
MARKER = b"ANCHORGATE_T7_SMOKE_CONTENT_8c5da5ce6a"


def server() -> None:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "AnchorGate mock")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host) for host in HOSTS]), critical=False)
            .sign(key, hashes.SHA256()))
    Path("/tmp/mock.key").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()))
    Path("/tmp/mock.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("/tmp/mock.crt", "/tmp/mock.key")

    async def handle(reader, writer):
        try:
            message = await reader.readuntil(b"\r\n\r\n")
            body = await reader.readexactly(len(MARKER))
            assert message.startswith(b"POST /mock ") and body == MARKER
            await asyncio.sleep(2.5)  # The legacy logger samples once per second.
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            await writer.drain()
        finally:
            writer.close()

    async def run():
        async with await asyncio.start_server(handle, "0.0.0.0", 443, ssl=context) as endpoint:
            print("mock HTTPS ready", flush=True)
            await endpoint.serve_forever()

    asyncio.run(run())


def gateway() -> int:
    sys.path.insert(0, "/app")
    import claude_gateway
    import gateway as entrypoint

    if len(sys.argv) == 2:
        entrypoint.CLAUDE_RELAY = Path(__file__)
        return entrypoint.run()

    # The production relay still resolves names, supervises the firewall and
    # relays TLS. Accept only the fixture's WAN address as a DNS result.
    claude_gateway.is_public_ipv4 = lambda ip: ip == "172.31.78.10"
    claude_gateway.REFRESH_S = 4
    original_resolve = claude_gateway.resolve_ipv4

    async def resolve_fixture(host):
        if os.environ["T7_MOCK_DNS"] == "offline":
            return ()
        return await original_resolve(host)

    claude_gateway.resolve_ipv4 = resolve_fixture
    asyncio.run(claude_gateway.run(*sys.argv[1:]))
    return 0


def test_client() -> None:
    ctypes.CDLL(None).prctl(15, b"claude", 0, 0, 0)
    context = ssl.create_default_context(cafile="/tmp/mock.crt")
    for host, ip in HOSTS.items():
        assert socket.gethostbyname(host) == ip
        with closing(http.client.HTTPSConnection(host, timeout=8, context=context)) as handle:
            handle.request("POST", "/mock", body=MARKER)
            response = handle.getresponse()
            assert response.status == 200 and response.read() == b"ok"
    for ip in HOSTS.values():
        with socket.create_connection((ip, 443), timeout=2) as raw:
            raw.sendall(MARKER)
            raw.shutdown(socket.SHUT_WR)
            try:
                assert raw.recv(1) == b""
            except ConnectionResetError:
                pass
        with socket.create_connection((ip, 443), timeout=2) as raw:
            try:
                with context.wrap_socket(raw, server_hostname="blocked.example"):
                    raise AssertionError("wrong SNI was accepted")
            except (ConnectionError, ssl.SSLEOFError):
                pass
    print("PASS both mock TLS hosts, plaintext and wrong SNI rejected")


def check_denied(destinations: list[str]) -> None:
    for destination in destinations:
        address, port = destination.rsplit(",", 1)
        try:
            with socket.create_connection((address, int(port)), timeout=0.7):
                raise AssertionError(f"unexpectedly connected to {destination}")
        except OSError:
            continue
    print(f"PASS {len(destinations)} blocked destinations")


def check_dns_denied() -> None:
    try:
        socket.getaddrinfo("www.example.com", 443)
    except socket.gaierror:
        print("PASS external DNS blocked")
    else:
        raise AssertionError("external DNS succeeded")


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "server":
        server()
    elif mode == "client":
        test_client()
    elif mode == "block":
        check_denied(sys.argv[2:])
    elif mode == "dns":
        check_dns_denied()
    else:
        # Gateway supervisor calls the same fixture with two arguments
        # containing the lab interface and local Ollama host address.
        sys.exit(gateway())
