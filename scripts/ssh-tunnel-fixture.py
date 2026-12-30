"""One authorized ephemeral key, loopback only. No shell or external destinations."""
import pathlib
import socket
import sys
import threading

import paramiko


class Peer(paramiko.ServerInterface):
    def __init__(self):
        self.remote = threading.Event()

    def get_allowed_auths(self, username):
        return "publickey"

    def check_auth_publickey(self, username, key):
        if username == "fixture" and key.get_base64() == expected:
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_channel_direct_tcpip_request(self, chanid, origin, destination):
        if mode in ("local", "service") and destination == ("127.0.0.1", 19876):
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_port_forward_request(self, address, port):
        if mode != "remote" or (address, port) != ("127.0.0.1", 19876):
            return False
        self.remote.set()
        return port


directory = pathlib.Path(sys.argv[1])
mode = sys.argv[2]
expected = (directory / "identity.pub").read_text(encoding="ascii").split()[1]
host = paramiko.RSAKey.generate(2048)
with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(45)
    port = listener.getsockname()[1]
    (directory / "hosts").write_text(
        f"[127.0.0.1]:{port} {host.get_name()} {host.get_base64()}\n", encoding="ascii"
    )
    (directory / "ready").write_text(str(port), encoding="ascii")
    for attempt in range(4 if mode == "service" else 1):
        conn, _ = listener.accept()
        with conn, paramiko.Transport(conn) as transport:
            peer = Peer()
            transport.add_server_key(host)
            transport.start_server(server=peer)
            if mode == "service" and attempt == 0:
                if transport.accept(15) is not None or transport.is_active():
                    raise RuntimeError("authentication test opened channel or did not disconnect")
                continue
            if mode in ("local", "service"):
                channel = transport.accept(15)
                if channel is None:
                    raise RuntimeError("no direct-tcpip channel")
                with channel:
                    channel.settimeout(5)
                    if channel.recv(1) != b"A":
                        raise RuntimeError("incorrect payload")
                    channel.sendall(b"B")
                    if mode == "service" and attempt > 1:
                        while transport.is_active():
                            threading.Event().wait(0.05)
            else:
                if not peer.remote.wait(15):
                    raise RuntimeError("no remote forward")
                with transport.open_forwarded_tcpip_channel(
                    ("127.0.0.1", 19877), ("127.0.0.1", 19876)
                ) as channel:
                    channel.settimeout(5)
                    channel.sendall(b"A")
                    if channel.recv(1) != b"B":
                        raise RuntimeError("incorrect response")
