"""Integration checks with real TLS handshakes and disposable identities."""

import asyncio
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import quantumshield as qs


class ChatTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name) / "identities"
        qs.initialize(self.state)

    def test_setup_preserves_existing_keys(self):
        private = self.state / "alice" / "private.pem"
        original = private.read_bytes()
        with self.assertRaises(qs.LabError):
            qs.initialize(self.state)
        self.assertEqual(private.read_bytes(), original)
        self.assertEqual(private.stat().st_mode & 0o777, 0o600)

    def test_demo_negotiates_and_delivers_unicode(self):
        message = "Bonjour Bob, ça marche !"
        result = subprocess.run(
            [sys.executable, qs.__file__, "demo", "--message", message],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        for expected in [
            message,
            "Alice received:",
            "Protocol version: TLSv1.3",
            f"Ciphersuite: {qs.CIPHER}",
            f"Negotiated TLS1.3 group: {qs.GROUP}",
            "Verification: OK",
            "Signature type: mldsa65",
            "Verified peername: bob.localhost",
        ]:
            self.assertIn(expected, result.stdout)

    def rejected(self, changes, reason):
        async def handshake():
            address = qs.local_address()
            args = qs.command(self.state, "alice", address)
            for option, value in changes.items():
                index = args.index(option)
                args[index : index + 2] = (
                    [option, str(value)] if value is not None else []
                )
            with tempfile.TemporaryFile() as logs:
                async with asyncio.timeout(10):
                    async with qs.endpoint(
                        qs.command(self.state, "bob", address), logs
                    ) as server:
                        while True:
                            async with qs.endpoint(
                                args, asyncio.subprocess.PIPE
                            ) as client:
                                output, errors = await client.communicate(
                                    b"test payload\n"
                                )
                            if (
                                b"Connection refused" not in errors
                                or server.returncode is not None
                            ):
                                break
                            await asyncio.sleep(0.03)
                        await server.wait()
                        received = await server.stdout.read()
                self.assertNotIn(b"test payload", received)
                self.assertEqual(output, b"")
                self.assertIn(reason, (qs.report(logs) + errors.decode()).lower())

        asyncio.run(handshake())

    def test_classical_only_group_rejected(self):
        self.rejected({"-groups": "X25519"}, "no suitable key share")

    def test_client_certificate_required(self):
        self.rejected(
            {"-cert": None, "-key": None}, "peer did not return a certificate"
        )

    def test_untrusted_client_with_same_name_rejected(self):
        other = Path(self.temp.name) / "other"
        qs.initialize(other)
        self.rejected(
            {
                "-cert": other / "alice" / "public.pem",
                "-key": other / "alice" / "private.pem",
            },
            "self-signed certificate",
        )

    def test_wrong_server_name_rejected(self):
        self.rejected(
            {"-verify_hostname": "someone-else.localhost"}, "hostname mismatch"
        )


if __name__ == "__main__":
    unittest.main()
