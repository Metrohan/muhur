"""TLS context for Mühür's own HTTPS requests.

Certificate checking stays on. The system trust store is loaded first; the
Mozilla CA bundle from certifi, when it is installed, is added on top. Old
Windows installs (8.1, unpatched 10) lack current root certificates, and without
the bundle every request fails with CERTIFICATE_VERIFY_FAILED.
"""
import ssl


def tls_context() -> ssl.SSLContext:
    context = ssl.create_default_context()
    try:
        import certifi
        context.load_verify_locations(cafile=certifi.where())
    except Exception:
        pass
    return context
