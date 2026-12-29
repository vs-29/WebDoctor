"""Local servers, so that the tests never touch the internet."""

import http.server
import ipaddress
import socket
import ssl
import threading
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

import dns.flags
import dns.message
import dns.rcode
import dns.rrset
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


@pytest.fixture(autouse=True)
def no_proxy_or_keys(monkeypatch):
    for name in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    for name in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL",
                 "OLLAMA_HOST", "WEBDOCTOR_PROVIDER", "WEBDOCTOR_MODEL"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def web():
    """Start HTTP servers. `web(handler)` returns the base URL."""
    servers = []

    def start(respond, context=None):
        class Handler(http.server.BaseHTTPRequestHandler):
            def handle_any(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length)
                status, headers, content = respond(self.path, self.headers, body)
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                self.wfile.write(content)

            do_GET = do_POST = handle_any

            def log_message(self, *args):
                pass

        class Server(http.server.ThreadingHTTPServer):
            def handle_error(self, request, client_address):
                pass  # clients that reject the certificate hang up, as they should

        server = Server(("127.0.0.1", 0), Handler)
        if context:
            server.socket = context.wrap_socket(
                server.socket, server_side=True, do_handshake_on_connect=False)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        scheme = "https" if context else "http"
        return f"{scheme}://localhost:{server.server_port}"

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


class Authority:
    """A throwaway certificate authority: root, then intermediate, then leaf."""

    def __init__(self, folder):
        self.folder = folder
        self.root, self.root_key = self._issue("Test Root", ca=True)
        self.mid, self.mid_key = self._issue(
            "Test Intermediate", ca=True, issuer=(self.root, self.root_key))
        self.root_file = folder / "root.pem"
        self.root_file.write_bytes(self._pem(self.root))

    @staticmethod
    def _pem(cert):
        return cert.public_bytes(serialization.Encoding.PEM)

    def _issue(self, name, ca=False, issuer=None, names=(), start=-1, end=365):
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        issuer_cert, issuer_key = issuer or (None, key)
        now = datetime.now(UTC)
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer_cert.subject if issuer_cert else subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now + timedelta(days=start))
            .not_valid_after(now + timedelta(days=end, hours=1))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                issuer_key.public_key()), False)
        )
        if ca:
            builder = builder.add_extension(x509.KeyUsage(
                digital_signature=True, key_cert_sign=True, crl_sign=True,
                content_commitment=False, key_encipherment=False, data_encipherment=False,
                key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
        if names:
            builder = builder.add_extension(x509.SubjectAlternativeName([
                x509.IPAddress(ipaddress.ip_address(n)) if n[0].isdigit() else x509.DNSName(n)
                for n in names]), critical=False)
        return builder.sign(issuer_key, hashes.SHA256()), key

    def context(self, names=("localhost",), chain=True, self_signed=False, **dates):
        cert, key = self._issue(
            names[0], names=names, issuer=None if self_signed else (self.mid, self.mid_key),
            **dates)
        file = self.folder / "server.pem"
        file.write_bytes(
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption())
            + self._pem(cert)
            + (self._pem(self.mid) if chain and not self_signed else b""))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(file)
        return context


@pytest.fixture
def authority(tmp_path):
    return Authority(tmp_path)


@pytest.fixture
def dns_server():
    """A DNS server on localhost. Give it {(name, type): [records] or an rcode}."""

    @contextmanager
    def start(zone):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))

        def serve():
            while True:
                try:
                    data, address = sock.recvfrom(4096)
                except OSError:
                    return
                query = dns.message.from_wire(data)
                question = query.question[0]
                kind = dns.rdatatype.to_text(question.rdtype)
                answer = zone.get((question.name.to_text(omit_final_dot=True), kind), [])
                reply = dns.message.make_response(query)
                reply.flags |= dns.flags.RA
                if isinstance(answer, int):
                    reply.set_rcode(answer)
                else:
                    for name, ttl, rtype, value in answer:
                        reply.answer.append(dns.rrset.from_text(name, ttl, "IN", rtype, value))
                sock.sendto(reply.to_wire(), address)

        threading.Thread(target=serve, daemon=True).start()
        try:
            yield sock.getsockname()[1]
        finally:
            sock.close()

    return start
