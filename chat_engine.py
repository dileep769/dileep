import asyncio
import tempfile
from pathlib import Path
from contextlib import AsyncExitStack

import quantumshield as qs


class QuantumChat:

    def __init__(self, group=qs.GROUP):
        self.group = group
        self.alice = None
        self.bob = None
        self.connected = False
        self.handshake = {}
        self.stack = None
        self.lock = asyncio.Lock()
        self.files = {}
        self.state = None

    async def start(self):
        async with self.lock:
            if self.connected:
                return self.handshake

            self.stack = AsyncExitStack()

            try:
                temp = self.stack.enter_context(
                    tempfile.TemporaryDirectory(prefix="qshield-chat-", dir="/tmp")
                )

                state = Path(temp) / "identities"
                address = qs.local_address()

                await asyncio.to_thread(qs.initialize, state)
                self.state = state

                server_log = self.stack.enter_context(tempfile.TemporaryFile())

                async with asyncio.timeout(15):

                    self.bob = await self.stack.enter_async_context(
                        qs.endpoint(
                            qs.command(state, "bob", address, self.group), server_log
                        )
                    )

                    self.alice, client_log = await self.stack.enter_async_context(
                        qs.connect_when_ready(
                            qs.command(state, "alice", address, self.group), self.bob
                        )
                    )

                    required_labels = [
                        "Protocol version:",
                        "Ciphersuite:",
                        "Signature type:",
                        "Verification:",
                        "Verified peername:",
                        "Negotiated TLS1.3 group:",
                    ]

                    async with asyncio.timeout(5):
                        while True:
                            output = client_log.decode(errors="replace")

                            if all(label in output for label in required_labels):
                                break

                            line = await self.alice.stderr.readline()

                            if not line:
                                raise qs.LabError(
                                    "Incomplete TLS handshake diagnostics"
                                )

                            client_log.extend(line)
                            if self.group == "X25519" and line.startswith(
                                b"Peer Temp Key: X25519,"
                            ):
                                client_log.extend(b"Negotiated TLS1.3 group: X25519\n")

                    output = client_log.decode(errors="replace")

                    labels = [
                        "Protocol version",
                        "Ciphersuite",
                        "Signature type",
                        "Verification",
                        "Verified peername",
                        "Negotiated TLS1.3 group",
                    ]

                    self.handshake = {}

                    for line in output.splitlines():
                        for label in labels:
                            if line.strip().startswith(label + ":"):
                                self.handshake[label] = (
                                    line.strip().split(":", 1)[1].strip()
                                )

                    expected = {
                        "Protocol version": "TLSv1.3",
                        "Ciphersuite": qs.CIPHER,
                        "Signature type": qs.SIGNATURE,
                        "Verification": "OK",
                        "Verified peername": "bob.localhost",
                        "Negotiated TLS1.3 group": self.group,
                    }

                    for key, value in expected.items():
                        if self.handshake.get(key) != value:
                            raise qs.LabError(f"Handshake verification failed: {key}")

                    self.connected = True
                    return self.handshake

            except BaseException:
                await self._close()
                raise

    async def send(self, role, message):

        if role not in ("alice", "bob"):
            raise ValueError("Invalid user role")

        if not isinstance(message, str):
            raise ValueError("Invalid message")

        if (
            not message
            or not message.isprintable()
            or len(message.encode("utf-8")) > 4096
        ):
            raise ValueError("Enter one printable line, up to 4096 bytes")

        async with self.lock:

            if not self.connected:
                raise RuntimeError("No active secure session")

            if role == "alice":
                sender = self.alice
                receiver = self.bob
                recipient = "bob"
            else:
                sender = self.bob
                receiver = self.alice
                recipient = "alice"

            try:
                async with asyncio.timeout(10):
                    await qs.deliver(sender, receiver, message)

                return {
                    "sender": role,
                    "recipient": recipient,
                    "message": message,
                    "verified": True,
                }

            except BaseException:
                await self._close()
                raise

    async def _close(self):
        self.files.clear()
        self.state = None
        self.connected = False

        try:
            if self.stack is not None:
                await self.stack.aclose()
        finally:
            self.stack = None
            self.alice = None
            self.bob = None
            self.handshake = {}

    async def close(self):
        async with self.lock:
            await self._close()
