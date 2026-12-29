"""Local servers, so that the tests never touch the internet."""

import socket
import threading
from contextlib import contextmanager

import dns.flags
import dns.message
import dns.rcode
import dns.rrset
import pytest


@pytest.fixture(autouse=True)
def no_proxy(monkeypatch):
    for name in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)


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
