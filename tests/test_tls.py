"""Verify negotiated groups on real TLS connections with an isolated trust store."""
from __future__ import annotations

import socket
import ssl
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from locugard.tls import server_ssl_context
from tests.test_auth_scenarios import HAS_WEB, _gen_tls


class TestServerTLS(unittest.TestCase):
    def test_legacy_runtime_warns_or_refuses_startup(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        with patch.object(ssl, "OPENSSL_VERSION_INFO", (3, 0, 0)):
            with self.assertLogs("uvicorn.error", level="WARNING"):
                self.assertIs(server_ssl_context(None, lambda: context), context)
            with self.assertRaisesRegex(RuntimeError, "Hybrid TLS"):
                server_ssl_context(None, lambda: context, require_hybrid_support=True)

    @unittest.skipUnless(HAS_WEB and hasattr(ssl.SSLContext, "set_groups")
                         and ssl.OPENSSL_VERSION_INFO >= (3, 5), "Requires Python 3.15+, OpenSSL 3.5+ and [web]")
    def test_hybrid_preference_and_classical_fallback(self):
        with tempfile.TemporaryDirectory() as td:
            ca, cert, key = _gen_tls(Path(td))
            server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server.load_cert_chain(cert, key)
            server_ssl_context(None, lambda: server, require_hybrid_support=True)
            for offered, expected in [
                ("X25519MLKEM768", "X25519MLKEM768"),
                ("X25519:X25519MLKEM768", "X25519MLKEM768"),
                ("X25519", "X25519"),
                ("P-256", "secp256r1"),
            ]:
                with self.subTest(offered=offered):
                    client = ssl.create_default_context(cafile=str(ca))
                    client.set_groups(offered)
                    local, remote = socket.socketpair()
                    with local, remote, ThreadPoolExecutor(max_workers=1) as pool:
                        local.settimeout(5)
                        remote.settimeout(5)
                        accepted = pool.submit(server.wrap_socket, local, server_side=True)
                        with client.wrap_socket(remote, server_hostname="localhost") as connection:
                            with accepted.result(timeout=5) as peer:
                                self.assertEqual(connection.version(), "TLSv1.3")
                                self.assertEqual(connection.group().lower(), expected.lower())
                                self.assertEqual(connection.group(), peer.group())
