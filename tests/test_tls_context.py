import ssl
import sys
import unittest
from unittest import mock

from tls_context import tls_context


class TlsContextTests(unittest.TestCase):
    def test_verification_stays_on(self):
        ctx = tls_context()
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)

    def test_works_without_certifi(self):
        with mock.patch.dict(sys.modules, {"certifi": None}):
            ctx = tls_context()
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)

    def test_a_broken_certifi_does_not_stop_the_app(self):
        fake = mock.Mock()
        fake.where.return_value = "/nonexistent/cacert.pem"
        with mock.patch.dict(sys.modules, {"certifi": fake}):
            ctx = tls_context()
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)


if __name__ == "__main__":
    unittest.main()
