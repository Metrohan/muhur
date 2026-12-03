"""The popup's locked screen, driven through node with a stub DOM.

The extension had no test of its own. This covers one thing: a button that
cannot work on this platform must not be offered.
"""

import json
from pathlib import Path
import shutil
import subprocess
import unittest

ROOT = Path(__file__).resolve().parent.parent
POPUP = ROOT / "zen-extension" / "popup.js"
HARNESS = Path(__file__).resolve().parent / "popup_harness.mjs"


def run_popup(**state) -> dict:
    result = subprocess.run(
        ["node", str(HARNESS), str(POPUP)],
        input=json.dumps(state),
        text=True,
        capture_output=True,
        check=True,
        encoding="utf-8",
    )
    return json.loads(result.stdout.strip().splitlines()[-1])


@unittest.skipIf(shutil.which("node") is None, "node yok, eklenti arayüzü sınanamıyor")
class PopupLockedScreenTests(unittest.TestCase):
    def test_no_sensor_hides_the_fingerprint_button(self):
        out = run_popup(locked=True, fingerprint_available=False)
        self.assertTrue(out["hidden"])
        self.assertFalse(out["fingerprint_endpoint_called"])
        # and the text says what to do instead of blaming the fingerprint
        self.assertIn("Mühür penceresinden", out["description"])

    def test_a_sensor_keeps_the_button_and_auto_unlocks(self):
        out = run_popup(locked=True, fingerprint_available=True)
        self.assertFalse(out["hidden"])
        self.assertTrue(out["fingerprint_endpoint_called"])

    def test_an_unlocked_vault_asks_for_matches(self):
        out = run_popup(locked=False, fingerprint_available=False)
        self.assertFalse(out["fingerprint_endpoint_called"])
        self.assertIn("/v1/status", out["paths"])


if __name__ == "__main__":
    unittest.main()
