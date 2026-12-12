import http.server
import json
import threading
import unittest
from auditor import audit_batch


class MockHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self):
        if self.path == "/healthy-json":
            body = json.dumps({"ok": True, "items": list(range(50))}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/fake-200-stub":
            body = b"<html><body>Loading security check...</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/fake-200-captcha":
            body = (b"<html><body>Please solve captcha challenge " + b"x" * 4000 + b"</body></html>")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/blocked-datadome":
            self.send_response(403)
            self.send_header("x-datadome", "protected")
            self.end_headers()
            self.wfile.write(b"Access Denied")


class TestApiTelemetryAuditor(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockHandler)
        cls.port = cls.srv.server_address[1]
        cls.t = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.t.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def test_detects_healthy_fake200_and_blocked(self):
        base = f"http://127.0.0.1:{self.port}"
        results = audit_batch([
            {"name": "clean_api", "url": f"{base}/healthy-json", "expect_json": True},
            {"name": "tiny_stub", "url": f"{base}/fake-200-stub", "min_bytes": 2048},
            {"name": "captcha_200", "url": f"{base}/fake-200-captcha", "min_bytes": 2048},
            {"name": "waf_403", "url": f"{base}/blocked-datadome"},
        ])
        by_name = {r["name"]: r for r in results}
        self.assertEqual(by_name["clean_api"]["verdict"], "HEALTHY")
        self.assertTrue(by_name["clean_api"]["is_valid_json"])
        self.assertEqual(by_name["tiny_stub"]["verdict"], "FAKE_200_SUSPECT")
        self.assertEqual(by_name["captcha_200"]["verdict"], "FAKE_200_SUSPECT")
        self.assertIn("Captcha", by_name["captcha_200"]["waf_signals"])
        self.assertEqual(by_name["waf_403"]["verdict"], "BLOCKED")
        self.assertIn("DataDome-Header", by_name["waf_403"]["waf_signals"])


if __name__ == "__main__":
    unittest.main()
