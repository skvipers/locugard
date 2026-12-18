"""TLS key exchange for the LocuGard HTTPS server."""
from __future__ import annotations

import logging
import ssl
from collections.abc import Callable


def server_ssl_context(
    _config,
    default_factory: Callable[[], ssl.SSLContext],
    *,
    require_hybrid_support: bool = False,
) -> ssl.SSLContext:
    """Uvicorn SSL context factory. Older clients can still negotiate classical TLS."""
    context = default_factory()
    logger = logging.getLogger("uvicorn.error")
    if hasattr(context, "set_groups") and ssl.OPENSSL_VERSION_INFO >= (3, 5):
        # A separate preference tier requests a hybrid share even when the
        # client's first flight only contains a classical share.
        try:
            context.set_groups("X25519MLKEM768/DEFAULT")
        except ssl.SSLError:
            if require_hybrid_support:
                raise
            logger.warning("Hybrid TLS group unavailable. Using the runtime's default TLS groups.")
        else:
            logger.info("TLS key exchange prefers X25519MLKEM768 with classical fallback.")
    elif require_hybrid_support:
        raise RuntimeError("Hybrid TLS configuration requires Python 3.15+ with OpenSSL 3.5+")
    else:
        logger.warning("Cannot configure hybrid TLS preference. Using the runtime's default TLS groups.")
    return context
