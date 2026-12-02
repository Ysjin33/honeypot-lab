import os
import socket
import sys
import threading
import uuid

import paramiko

from common import log_event

HOST_KEY_PATH = "ssh_host_key.pem"
BANNER = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"


def load_or_create_host_key(path):
    if os.path.exists(path):
        host_key = paramiko.RSAKey(filename=path)
    else:
        host_key = paramiko.RSAKey.generate(2048)
        host_key.write_private_key_file(path)
    return host_key


class FakeSSH(paramiko.ServerInterface):
    def __init__(self, session, src_ip, src_port, dst_port):
        self.session = session
        self.src_ip = src_ip
        self.src_port = src_port
        self.dst_port = dst_port

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        log_event("mypot.login.failed", session=self.session,
                  src_ip=self.src_ip, src_port=self.src_port,
                  dst_port=self.dst_port, username=username, password=password)
        return paramiko.AUTH_FAILED


def handle(client, addr, dst_port, host_key):
    session = uuid.uuid4().hex[:12]
    transport = None
    try:
        log_event("mypot.session.connect", session=session,
                  src_ip=addr[0], src_port=addr[1], dst_port=dst_port)
        transport = paramiko.Transport(client)
        transport.local_version = BANNER
        transport.add_server_key(host_key)
        transport.start_server(server=FakeSSH(session, addr[0], addr[1], dst_port))
        log_event("mypot.client.version", session=session, src_ip=addr[0],
          src_port=addr[1], dst_port=dst_port, version=transport.remote_version)
        transport.accept(30)          # nobody can open a channel; returns when they leave
    except Exception as exc:          # scanners send garbage; never crash
        log_event("mypot.session.error", session=session, src_ip=addr[0],
                  src_port=addr[1], dst_port=dst_port, error=type(exc).__name__)
    finally:
        if transport is not None:
            transport.close()
        client.close()


def main(bind_ip, port):
    host_key = load_or_create_host_key(HOST_KEY_PATH)
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((bind_ip, port))
    server.listen(50)
    print(f"listening on {bind_ip}:{port}")
    try:
        while True:
            client, addr = server.accept()
            threading.Thread(target=handle, args=(client, addr, port, host_key),
                             daemon=True).start()
    except KeyboardInterrupt:
        print("\nshutting down")
    finally:
        server.close()


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(f"usage: python {sys.argv[0]} <bind_ip> <port>", file=sys.stderr)
        sys.exit(1)
    main(sys.argv[1], int(sys.argv[2]))