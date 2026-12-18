"""
X-Forwarded-For spoofing demo server — LOCALHOST ONLY.

Run vulnerable mode :  python3 server.py
Run protected mode  :  TRUST_XFF=0 python3 server.py
Custom port         :  PORT=8090 python3 server.py
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

HOST = "127.0.0.1"
PORT = int(os.environ.get("PORT", "8080"))
OFFICE_IP = "10.0.0.5"  # the only IP allowed into /admin (pretend "office" IP)

# VULNERABLE: trust the leftmost XFF value (fully client-controlled).
# PROTECTED : TRUST_XFF=0 -> always use the real socket (TCP peer) IP.
TRUST_XFF = os.environ.get("TRUST_XFF", "1") == "1"


def ip_the_app_trusts(headers, remote_addr):
    xff = headers.get("X-Forwarded-For", "")
    if TRUST_XFF and xff:
        return xff.split(",")[0].strip()  # <-- attacker controls this value
    return remote_addr                     # real TCP peer (ground truth)


class Handler(BaseHTTPRequestHandler):
    def _respond(self, code, text):
        body = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        remote = self.client_address[0]
        trusted = ip_the_app_trusts(self.headers, remote)
        xff = self.headers.get("X-Forwarded-For", "(none)")
        mode = "VULNERABLE (trusts XFF)" if TRUST_XFF else "PROTECTED (ignores XFF)"
        print(f"[server] {self.path:<8} remote={remote:<10} xff={xff!r:<28} -> app trusts: {trusted}")

        if self.path == "/admin":
            if trusted == OFFICE_IP:
                self._respond(200, f"200 OK - Welcome, admin! (app thinks you are {trusted})\n")
            else:
                self._respond(403, f"403 Forbidden - app sees you as {trusted}, not {OFFICE_IP}\n")
        else:
            self._respond(200, (
                f"XFF demo server @ http://{HOST}:{PORT}\n"
                f"mode            : {mode}\n"
                f"REMOTE_ADDR     : {remote}   (real TCP peer = ground truth)\n"
                f"X-Forwarded-For : {xff}\n"
                f"app trusts IP   : {trusted}\n\n"
                f"/admin is allowed only for {OFFICE_IP}\n"
            ))

    def log_message(self, *args):  # we print our own log line instead
        pass


if __name__ == "__main__":
    mode = "VULNERABLE" if TRUST_XFF else "PROTECTED"
    print(f"[*] Demo server ({mode}) running on http://{HOST}:{PORT} — Ctrl+C to stop")
    HTTPServer((HOST, PORT), Handler).serve_forever()
