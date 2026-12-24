"""The browser extension's fill popover, driven through node with a stub DOM.

Two things must hold: the popover can always be dismissed, and a failed
credential lookup tells the user instead of leaving a dead list.
"""

import json
from pathlib import Path
import shutil
import subprocess
import unittest

ROOT = Path(__file__).resolve().parent.parent
CONTENT = ROOT / "zen-extension" / "content.js"
HARNESS = Path(__file__).resolve().parent / "content_popover_harness.mjs"


def run_content(scenario: str) -> dict:
    result = subprocess.run(
        ["node", str(HARNESS), str(CONTENT)],
        input=json.dumps({"scenario": scenario}),
        text=True,
        capture_output=True,
        check=True,
        encoding="utf-8",
    )
    return json.loads(result.stdout.strip().splitlines()[-1])


@unittest.skipIf(shutil.which("node") is None, "node yok, eklenti arayüzü sınanamıyor")
class ContentPopoverTests(unittest.TestCase):
    def test_overlapping_focus_events_leave_one_popover(self):
        state = run_content("double_focus")
        self.assertEqual(state["attached"], 1)

    def test_escape_removes_every_popover(self):
        state = run_content("double_focus")
        self.assertEqual(state["afterEscape"], 0)

    def test_failed_credential_lookup_shows_the_error(self):
        state = run_content("credential_fails")
        self.assertIn("Kasa kilitli", state["text"])


if __name__ == "__main__":
    unittest.main()
