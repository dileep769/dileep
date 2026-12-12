"""One threaded HTTPS worker because rooms and TLS processes are local."""

import os
import ssl
from pathlib import Path

home = Path(os.environ["QS_HOME"])
bind = "127.0.0.1:5443"
workers = 1
threads = 8
timeout = 90
certfile = str(home / "server.crt")
keyfile = str(home / "server.key")


def ssl_context(conf, default_ssl_context_factory):
    context = default_ssl_context_factory()
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    return context
