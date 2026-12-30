"""Ephemeral loopback SSH peer. No authentication is accepted."""
import pathlib
import socket
import sys

import paramiko

class Peer(paramiko.ServerInterface):
    def get_allowed_auths(self, username):
        return "publickey"


directory = pathlib.Path(sys.argv[1])
key = paramiko.RSAKey.generate(2048)
with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(18)
    port = listener.getsockname()[1]
    (directory / "hosts").write_text(
        f"[127.0.0.1]:{port} {key.get_name()} {key.get_base64()}\n", encoding="ascii"
    )
    (directory / "port").write_text(str(port), encoding="ascii")
    conn, _ = listener.accept()
    with conn, paramiko.Transport(conn) as transport:
        transport.add_server_key(key)
        transport.start_server(server=Peer())
        transport.accept(10)
