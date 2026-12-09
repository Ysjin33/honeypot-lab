"""Fake router admin login page (low interaction HTTP honeypot)."""
import sys
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from common import log_event

MAX_BODY = 4096

LOGIN_PAGE = b"""<!DOCTYPE html>
<html><head><title>Router Admin</title></head><body>
<h2>Router Admin Login</h2>
<form method="POST" action="/admin">
  Username: <input name="user"><br>
  Password: <input name="pass" type="password"><br>
  <input type="submit" value="Log in">
</form></body></html>
"""

FAILED_PAGE = LOGIN_PAGE.replace(
    b"<h2>Router Admin Login</h2>",
    b"<h2>Router Admin Login</h2>\n<p style=\"color:red\">Invalid credentials</p>",
)


class FakeRouter(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.58 (Ubuntu)"
    sys_version = ""
    timeout = 10

    def version_string(self):
        # The default joins server_version + " " + sys_version, which leaves a
        # trailing space when sys_version is "". Real Apache has none.
        return self.server_version

    def base_field(self):
        return {
            "session": uuid.uuid4().hex[:12],
            "src_ip": self.client_address[0],
            "src_port": self.client_address[1],
            "dst_port": self.server.server_port,
            "method": self.command,
            "path": self.path,
            "user_agent": self.headers.get("User-Agent", ""),
        }

    def send_page(self, body, status=200):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        log_event("mypot.http.get", **self.base_field())
        self.send_page(LOGIN_PAGE)

    def do_POST(self):
        fields = self.base_field()

        # The client controls this header: it can be missing, not a number or negative.
        try:
            content_length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            content_length = 0
        if content_length < 0:
            content_length = 0

        if content_length > MAX_BODY:
            log_event("mypot.http.error", **fields,
                      error="body_too_large", content_length=content_length)
            self.send_page(b"", status=413)
            return

        body = self.rfile.read(content_length)
        form_data = parse_qs(body.decode("utf-8", errors="replace"))
        username = form_data.get("user", [""])[0]
        password = form_data.get("pass", [""])[0]

        log_event("mypot.http.login.failed", **fields,
                  username=username, password=password)
        self.send_page(FAILED_PAGE)

    def log_message(self, format, *args):
        pass


def main(bind_ip, port):
    server = ThreadingHTTPServer((bind_ip, port), FakeRouter)
    log_event("mypot.http.start", bind_ip=bind_ip, dst_port=port)
    print(f"HTTP pot listening on {bind_ip}:{port} (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        log_event("mypot.http.stop", bind_ip=bind_ip, dst_port=port)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(f"usage: python {sys.argv[0]} <bind_ip> <port>")
        sys.exit(1)
    main(sys.argv[1], int(sys.argv[2]))