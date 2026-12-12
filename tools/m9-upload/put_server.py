"""A write-only stand-in for an OCI bucket's pre-authenticated request,
for tools/m9-upload: PUT /p/TOKEN/o/NAME stores the body under ROOT/NAME;
anything else is refused. A file ROOT/.fail makes PUTs answer 403.
    python3 -I put_server.py PORT ROOT
"""
import http.server
import os
import sys

PORT, ROOT = int(sys.argv[1]), sys.argv[2]
PREFIX = "/p/drilltoken/o/"


class H(http.server.BaseHTTPRequestHandler):
    def do_PUT(self):
        if os.path.exists(os.path.join(ROOT, ".fail")):
            self.send_response(403)
            self.end_headers()
            return
        if not self.path.startswith(PREFIX):
            self.send_response(404)
            self.end_headers()
            return
        name = self.path[len(PREFIX):]
        if ".." in name or name.startswith("/"):
            self.send_response(400)
            self.end_headers()
            return
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n)
        path = os.path.join(ROOT, name)
        if os.path.exists(path):  # names are never reused
            self.send_response(409)
            self.end_headers()
            return
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(body)
        self.send_response(200)
        self.end_headers()

    def do_GET(self):  # write-only
        self.send_response(403)
        self.end_headers()

    def log_message(self, *a):
        pass


http.server.HTTPServer(("127.0.0.1", PORT), H).serve_forever()
