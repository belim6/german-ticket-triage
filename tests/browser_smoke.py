"""Serves the dashboard with the synthetic suite loaded, for a manual or screenshot check.

Not part of test discovery. Run: python3 -m unittest tests.browser_smoke
Open: http://127.0.0.1:4196/#key=test-key-0123456789abcdef   (stops after three minutes)
"""

import threading
import unittest

from tests.helpers import load_golden, send, service
from triage.server import make_server


class BrowserSmoke(unittest.TestCase):
    def test_serve(self):
        svc = service(rollout_stage="demo")
        for case in load_golden():
            for turn in case["turns"]:
                send(svc, turn["text"], case["category"], case["id"])
        server = make_server(svc)
        self.addCleanup(server.server_close)
        threading.Timer(180, server.shutdown).start()
        server.serve_forever()
