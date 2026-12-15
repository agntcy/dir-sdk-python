# Copyright AGNTCY Contributors (https://github.com/agntcy)
# SPDX-License-Identifier: Apache-2.0

"""X.509-SVID rotation: a long-lived channel keeps connecting after the SVID changes.

These tests run a real gRPC server that requires client certificates, and a
fake ``X509Source`` standing in for the SPIRE Workload API.
"""

from __future__ import annotations

import ipaddress
import os
import sys
import unittest
import unittest.mock
from collections.abc import Callable
from concurrent import futures
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import TYPE_CHECKING, cast

import grpc
from agntcy.dir_sdk.client import Client
from agntcy.dir_sdk.client.config import Config
from agntcy.dir_sdk.client.transport import channels
from agntcy.dir_sdk.client.transport.rotating_channel import RotatingChannel
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

if TYPE_CHECKING:
    from spiffe import X509Source

METHOD = "/test.Svc/Whoami"


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


class _Pki:
    def __init__(self) -> None:
        self.ca_key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.now(UTC)
        self.ca = (
            x509.CertificateBuilder()
            .subject_name(_name("test-ca"))
            .issuer_name(_name("test-ca"))
            .public_key(self.ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(hours=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .sign(self.ca_key, hashes.SHA256())
        )

    def issue(
        self, cn: str, *, san: bool = False
    ) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
        key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.now(UTC)
        builder = (
            x509.CertificateBuilder()
            .subject_name(_name(cn))
            .issuer_name(self.ca.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(hours=1))
            .add_extension(
                x509.ExtendedKeyUsage(
                    [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]
                ),
                False,
            )
        )
        if san:
            builder = builder.add_extension(
                x509.SubjectAlternativeName(
                    [
                        x509.DNSName("localhost"),
                        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                    ]
                ),
                False,
            )
        return builder.sign(self.ca_key, hashes.SHA256()), key


def _pem_cert(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _pem_key(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


class FakeSource:
    """Stands in for ``spiffe.X509Source``: holds an SVID and notifies subscribers."""

    def __init__(self, pki: _Pki, cn: str) -> None:
        self._pki = pki
        self.bundles = [SimpleNamespace(x509_authorities=[pki.ca])]
        self.subscribers: list[Callable[[], None]] = []
        self.closed = False
        self.rotate(cn, notify=False)

    def rotate(self, cn: str, *, notify: bool = True) -> None:
        cert, key = self._pki.issue(cn)
        self.svid = SimpleNamespace(private_key=key, leaf=cert)
        if notify:
            self.notify()

    def notify(self) -> None:
        for callback in list(self.subscribers):
            callback()

    def subscribe_for_updates(self, callback: Callable[[], None]) -> None:
        self.subscribers.append(callback)

    def close(self) -> None:
        self.closed = True


def _serve(pki: _Pki) -> tuple[grpc.Server, int]:
    """A server that requires a client certificate and answers with its CN."""

    def whoami(_request: bytes, context: grpc.ServicerContext) -> bytes:
        cn = context.auth_context().get("x509_common_name", [b"?"])[0]
        return bytes(cn)

    handler = grpc.method_handlers_generic_handler(
        "test.Svc",
        {"Whoami": grpc.unary_unary_rpc_method_handler(whoami)},
    )
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=4))
    server.add_generic_rpc_handlers((handler,))
    cert, key = pki.issue("localhost", san=True)
    credentials = grpc.ssl_server_credentials(
        [(_pem_key(key), _pem_cert(cert))],
        root_certificates=_pem_cert(pki.ca),
        require_client_auth=True,
    )
    port = server.add_secure_port("localhost:0", credentials)
    server.start()
    return server, port


class TestRotatingChannel(unittest.TestCase):
    pki: _Pki
    server: grpc.Server
    port: int

    @classmethod
    def setUpClass(cls) -> None:
        cls.pki = _Pki()
        cls.server, cls.port = _serve(cls.pki)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.stop(None)

    def _channel(
        self, source: FakeSource, **kwargs: float
    ) -> tuple[RotatingChannel, Config]:
        config = Config(server_address=f"localhost:{self.port}", auth_mode="x509")
        channel = channels.create_x509_channel_from_source(
            config, cast("X509Source", source)
        )
        if kwargs:
            channel._retire_after = kwargs["retire_after"]
        self.addCleanup(channel.close)
        return channel, config

    def _whoami(self, channel: grpc.Channel) -> str:
        call = channel.unary_unary(METHOD)
        return call(b"", timeout=10).decode()

    def test_same_channel_presents_the_rotated_svid(self) -> None:
        source = FakeSource(self.pki, "workload-1")
        channel, _ = self._channel(source)
        # A stub-style callable made before the rotation must follow it too.
        before = channel.unary_unary(METHOD)
        assert before(b"", timeout=10) == b"workload-1"

        source.rotate("workload-2")

        assert before(b"", timeout=10) == b"workload-2"
        assert self._whoami(channel) == "workload-2"

    def test_rotation_is_followed_repeatedly(self) -> None:
        source = FakeSource(self.pki, "workload-1")
        channel, _ = self._channel(source)
        for n in range(2, 5):
            source.rotate(f"workload-{n}")
            assert self._whoami(channel) == f"workload-{n}"

    def test_unchanged_material_does_not_rebuild_the_channel(self) -> None:
        source = FakeSource(self.pki, "workload-1")
        channel, _ = self._channel(source)
        first = channel._channel
        source.notify()
        source.notify()
        assert channel._channel is first
        assert self._whoami(channel) == "workload-1"

    def test_failed_rebuild_keeps_the_previous_channel(self) -> None:
        source = FakeSource(self.pki, "workload-1")
        channel, _ = self._channel(source)
        first = channel._channel
        # The source reports an update but its material cannot be read.
        del source.svid
        source.notify()
        assert channel._channel is first

    def test_retired_channels_are_closed_after_the_grace_period(self) -> None:
        source = FakeSource(self.pki, "workload-1")
        channel, _ = self._channel(source, retire_after=0.0)
        first = channel._channel
        closed: list[grpc.Channel] = []
        first.close = lambda: closed.append(first)
        source.rotate("workload-2")  # retires `first`
        source.rotate("workload-3")  # closes retired channels older than 0s
        assert closed == [first]

    def test_close_closes_the_source_and_stops_following(self) -> None:
        source = FakeSource(self.pki, "workload-1")
        channel, _ = self._channel(source)
        channel.close()
        assert source.closed
        current = channel._channel
        source.rotate("workload-2")
        assert channel._channel is current
        channel.close()  # idempotent


class TestCreateX509Channel(unittest.TestCase):
    def test_svid_timeout_is_configurable_and_passed_to_the_source(self) -> None:
        pki = _Pki()
        source = FakeSource(pki, "workload-1")
        fake = SimpleNamespace(
            WorkloadApiClient=unittest.mock.MagicMock(),
            X509Source=unittest.mock.MagicMock(return_value=source),
        )
        config = Config(
            spiffe_socket_path="unix:///spire.sock", spiffe_svid_timeout=12.5
        )
        with unittest.mock.patch.dict(sys.modules, {"spiffe": fake}):
            channel = channels.create_x509_channel(config)
        assert fake.X509Source.call_args.kwargs["timeout_in_seconds"] == 12.5
        channel.close()
        assert source.closed
        fake.WorkloadApiClient.return_value.close.assert_called_once()

    def test_failing_to_get_the_first_svid_releases_the_workload_client(self) -> None:
        fake = SimpleNamespace(
            WorkloadApiClient=unittest.mock.MagicMock(),
            X509Source=unittest.mock.MagicMock(side_effect=RuntimeError("timeout")),
        )
        config = Config(spiffe_socket_path="unix:///spire.sock")
        with (
            unittest.mock.patch.dict(sys.modules, {"spiffe": fake}),
            self.assertRaises(RuntimeError),
        ):
            channels.create_x509_channel(config)
        fake.WorkloadApiClient.return_value.close.assert_called_once()

    def test_client_close_releases_the_channel(self) -> None:
        source = FakeSource(_Pki(), "workload-1")
        fake = SimpleNamespace(
            WorkloadApiClient=unittest.mock.MagicMock(),
            X509Source=unittest.mock.MagicMock(return_value=source),
        )
        config = Config(
            server_address="localhost:1",
            spiffe_socket_path="unix:///spire.sock",
            auth_mode="x509",
        )
        with unittest.mock.patch.dict(sys.modules, {"spiffe": fake}):
            client = Client(config)
        client.close()
        assert source.closed


class TestConfigSvidTimeout(unittest.TestCase):
    def test_default_and_env(self) -> None:
        assert Config().spiffe_svid_timeout == Config.DEFAULT_SPIFFE_SVID_TIMEOUT
        with unittest.mock.patch.dict(
            os.environ, {"DIRECTORY_CLIENT_SPIFFE_SVID_TIMEOUT": "7.5"}
        ):
            assert Config.load_from_env().spiffe_svid_timeout == 7.5


if __name__ == "__main__":
    unittest.main()
