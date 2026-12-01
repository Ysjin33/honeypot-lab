import socket
import sys
import threading
import uuid
from common import log_event


def handle(client, addr, dst_port):
    session = uuid.uuid4().hex[:12]
    try:
        log_event("mypot.session.connect", session=session,
                  src_ip=addr[0], src_port=addr[1], dst_port=dst_port)
        client.settimeout(5)
        data = client.recv(1024)
        if data:
            log_event("mypot.data", session=session, src_ip=addr[0],
                      src_port=addr[1], dst_port=dst_port,
                      data=data[:200].decode("utf-8", errors="replace"))
    except socket.timeout:
        pass
    except OSError as exc:
        print(f"handler error from {addr[0]}: {exc!r}", file=sys.stderr)
    finally:
        client.close()


def serve(bind_ip, port):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((bind_ip, port))
    srv.listen(50)
    print(f"listening on {bind_ip}:{port} (Ctrl+C to stop)", file=sys.stderr)
    try:
        while True:
            client, addr = srv.accept()
            threading.Thread(target=handle, args=(client, addr, port),
                             daemon=True).start()
    except KeyboardInterrupt:
        print("\nstopping", file=sys.stderr)
    finally:
        srv.close()


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(f"usage: python {sys.argv[0]} <bind_ip> <port>")
    serve(sys.argv[1], int(sys.argv[2]))