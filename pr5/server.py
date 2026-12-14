import http.server, datetime, os

LOG = "access.log"


class Handler(http.server.SimpleHTTPRequestHandler):
    def log_request(self, code="-", size="-"):
        ts = datetime.datetime.now().strftime("%d/%b/%Y:%H:%M:%S +0000")
        ua = self.headers.get("User-Agent", "-")
        ref = self.headers.get("Referer", "-")
        status = getattr(code, "value", code)
        line = f'{self.client_address[0]} - - [{ts}] "{self.requestline}" {status} {size} "{ref}" "{ua}"\n'
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(line)


http.server.HTTPServer(("127.0.0.1", 8080), Handler).serve_forever()
