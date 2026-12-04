"""Run the suite offline while permitting the explicit local TLS test server."""

import ipaddress
import socket
from typing import Any

import pytest


@pytest.fixture(autouse=True)
def loopback_only(monkeypatch: pytest.MonkeyPatch) -> None:
    real_resolve = socket.getaddrinfo
    real_connect = socket.socket.connect

    def check(host: str | bytes | None) -> None:
        if isinstance(host, bytes):
            host = host.decode("ascii")
        if host in (None, "localhost"):
            return
        try:
            if ipaddress.ip_address(host).is_loopback:
                return
        except ValueError:
            pass
        pytest.fail("tests may only resolve or connect to loopback addresses")

    def resolve(host: str | bytes | None, *args: Any, **kwargs: Any) -> list[Any]:
        check(host)
        return real_resolve(host, *args, **kwargs)

    def connect(sock: socket.socket, address: Any) -> None:
        if sock.family in {socket.AF_INET, socket.AF_INET6}:
            check(address[0])
        return real_connect(sock, address)

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    monkeypatch.setattr(socket.socket, "connect", connect)
