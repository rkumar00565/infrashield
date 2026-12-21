import asyncssh
import pytest

from infrashield import connectivity
from infrashield.models import Asset


class _Server(asyncssh.SSHServer):
    def begin_auth(self, username):
        return True


async def _start(tmp_path):
    host_key = asyncssh.generate_private_key("ssh-ed25519")
    client_key = asyncssh.generate_private_key("ssh-ed25519")
    (tmp_path / "id").write_bytes(client_key.export_private_key())
    (tmp_path / "id").chmod(0o600)
    pub = client_key.export_public_key()

    class S(_Server):
        def public_key_auth_supported(self):
            return True

        def validate_public_key(self, username, key):
            return key.export_public_key() == pub

    async def handle(proc):
        proc.stdout.write("infrashield\n")
        proc.exit(0)

    server = await asyncssh.create_server(S, "127.0.0.1", 0, server_host_keys=[host_key], process_factory=handle)
    port = server.sockets[0].getsockname()[1]
    return server, port


async def test_unpinned_host_key_refused(tmp_path):
    server, port = await _start(tmp_path)
    a = Asset(id="t", host="127.0.0.1", port=port, key_path=str(tmp_path / "id"))
    res = await connectivity.validate(a)
    server.close()
    assert not res.ok and "not pinned" in res.detail


async def test_pinned_key_connects_and_wrong_key_refused(tmp_path):
    server, port = await _start(tmp_path)
    pub, fp = await connectivity.fetch_host_key("127.0.0.1", port)
    a = Asset(id="t", host="127.0.0.1", port=port, key_path=str(tmp_path / "id"), host_key=pub)
    ok = await connectivity.validate(a)
    assert ok.ok, ok.detail
    other = asyncssh.generate_private_key("ssh-ed25519").export_public_key("openssh").decode()
    bad = await connectivity.validate(a.model_copy(update={"host_key": other}))
    server.close()
    assert not bad.ok
