"""QuantumShield: a two-person, loopback TLS 1.3 chat lab for Ubuntu."""

import argparse
import asyncio
from contextlib import asynccontextmanager
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile

GROUP = "X25519MLKEM768"
SIGNATURE = "mldsa65"
CIPHER = "TLS_AES_256_GCM_SHA384"
IDENTITIES = Path(__file__).resolve().parent / ".quantumshield-identities"
PEERS = {"alice": "bob", "bob": "alice"}


class LabError(Exception):
    """An expected setup or connection failure."""


def openssl(*args):
    result = subprocess.run(["openssl", *args], capture_output=True, text=True)
    if result.returncode:
        raise LabError(result.stderr.strip() or "OpenSSL failed.")
    return result.stdout.strip()


def doctor():
    if not shutil.which("openssl"):
        raise LabError("Install the Ubuntu openssl package, then run doctor again.")
    version = openssl("version")
    print(version, flush=True)
    for option, name in [
        ("-tls-groups", GROUP),
        ("-tls-signature-algorithms", SIGNATURE),
    ]:
        try:
            supported = openssl("list", option).lower().split(":")
        except LabError as exc:
            raise LabError(
                f"This lab requires an OpenSSL build with TLS support for {GROUP} and ML-DSA-65."
            ) from exc
        if name.lower() not in supported:
            raise LabError(
                f"Your OpenSSL build does not advertise {name} for TLS. Check for an Ubuntu OpenSSL update."
            )
    print("Available for TLS: X25519MLKEM768 and ML-DSA-65.", flush=True)


def initialize(destination):
    """Publish a complete pair of identities together. Never replace an existing set."""
    if destination.exists():
        raise LabError(
            f"Identities already exist at {destination}. Use the existing pair or choose a fresh --state path."
        )
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        staging = Path(temp) / "identities"
        staging.mkdir(mode=0o700)
        for role, usage in [("alice", "clientAuth"), ("bob", "serverAuth")]:
            folder = staging / role
            folder.mkdir(mode=0o700)
            openssl(
                "req",
                "-x509",
                "-newkey",
                "ML-DSA-65",
                "-noenc",
                "-keyout",
                str(folder / "private.pem"),
                "-out",
                str(folder / "public.pem"),
                "-subj",
                f"/CN={role}.localhost",
                "-days",
                "30",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-addext",
                "keyUsage=critical,digitalSignature",
                "-addext",
                f"extendedKeyUsage={usage}",
                "-addext",
                f"subjectAltName=DNS:{role}.localhost",
            )
            (folder / "private.pem").chmod(0o600)
        for role, peer in PEERS.items():
            shutil.copyfile(
                staging / peer / "public.pem", staging / role / "trusted-peer.pem"
            )
        staging.rename(destination)


def command(state, role, address, group=GROUP):
    peer = PEERS[role]
    folder = state / role
    if not all(
        (folder / f).is_file()
        for f in ("private.pem", "public.pem", "trusted-peer.pem")
    ):
        raise LabError(
            "Missing identity files. Run the init command once before opening the two terminals."
        )
    if role == "bob":
        args = [
            "s_server",
            "-accept",
            address,
            "-Verify",
            "1",
            "-naccept",
            "1",
            "-num_tickets",
            "0",
        ]
    else:
        args = [
            "s_client",
            "-connect",
            address,
            "-servername",
            "bob.localhost",
            "-nocommands",
        ]
    return [
        "openssl",
        *args,
        "-tls1_3",
        "-groups",
        group,
        "-sigalgs",
        SIGNATURE,
        "-ciphersuites",
        CIPHER,
        "-cert",
        str(folder / "public.pem"),
        "-key",
        str(folder / "private.pem"),
        "-CAfile",
        str(folder / "trusted-peer.pem"),
        "-no-CApath",
        "-no-CAstore",
        "-verify_hostname",
        f"{peer}.localhost",
        "-verify_return_error",
        "-partial_chain",
        "-quiet",
        "-brief",
        "-no_ign_eof",
    ]


@asynccontextmanager
async def endpoint(args, diagnostics):
    proc = await asyncio.create_subprocess_exec(
        *args,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=diagnostics,
    )
    try:
        yield proc
    finally:
        if proc.returncode is None:
            proc.stdin.close()
            try:
                await asyncio.wait_for(proc.wait(), 0.3)
            except TimeoutError:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
        await proc.wait()


def local_address():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return f"127.0.0.1:{sock.getsockname()[1]}"


@asynccontextmanager
async def connect_when_ready(args, server):
    while server.returncode is None:
        async with endpoint(args, asyncio.subprocess.PIPE) as client:
            log = bytearray()
            while line := await client.stderr.readline():
                log.extend(line)
                if line.strip() == b"CONNECTION ESTABLISHED":
                    yield client, log
                    return
            if b"Connection refused" not in log:
                raise LabError(
                    log.decode(errors="replace").strip() or "Alice could not connect."
                )
        await asyncio.sleep(0.002)
    raise LabError("Bob's listening process stopped.")


async def deliver(sender, receiver, message):
    line = (message + "\n").encode()
    sender.stdin.write(line)
    await sender.stdin.drain()
    if await receiver.stdout.readline() != line:
        raise LabError(
            "Delivery failed. The recipient did not receive the exact message."
        )


def report(diagnostics):
    diagnostics.seek(0)
    return diagnostics.read().decode(errors="replace")


async def demo(message):
    if not message or len(message.encode()) > 4096 or not message.isprintable():
        raise LabError("Choose one printable line between 1 and 4096 UTF-8 bytes.")
    with tempfile.TemporaryDirectory(prefix="qshield-", dir="/tmp") as temp:
        root = Path(temp)
        state, address = root / "keys", local_address()
        initialize(state)
        with tempfile.TemporaryFile() as server_log:
            try:
                async with asyncio.timeout(10):
                    async with endpoint(
                        command(state, "bob", address), server_log
                    ) as bob:
                        async with connect_when_ready(
                            command(state, "alice", address), bob
                        ) as (alice, client_log):
                            await deliver(alice, bob, message)
                            print("Bob received:", message)
                            await deliver(bob, alice, "Message received, Alice.")
                            print("Alice received: Message received, Alice.")
                            alice.stdin.close()
                            client_log.extend(await alice.stderr.read())
                            await alice.wait()
                            await bob.wait()
                            if alice.returncode or bob.returncode:
                                raise LabError("The session closed with an error.")
            except (
                TimeoutError,
                BrokenPipeError,
                ConnectionResetError,
                LabError,
            ) as exc:
                raise LabError(
                    f"Session failed ({type(exc).__name__}). {exc}\n{report(server_log)}"
                ) from exc
            print("\nHandshake observed by Alice")
            for line in client_log.decode(errors="replace").splitlines():
                if line.startswith(
                    (
                        "Protocol version:",
                        "Ciphersuite:",
                        "Signature type:",
                        "Verification:",
                        "Verified peername:",
                        "Negotiated TLS1.3 group:",
                    )
                ):
                    print(" ", line)
            print("\nPASS: both peers received the expected messages.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--state",
        type=Path,
        default=IDENTITIES,
        help="directory for persistent chat identities",
    )
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("doctor", help="check the OpenSSL capabilities")
    demo_parser = modes.add_parser(
        "demo", help="run a complete exchange using temporary keys"
    )
    demo_parser.add_argument("--message", default="Hello Bob, this is Alice at ESAIP.")
    modes.add_parser("init", help="create the two identities for interactive chat")
    for role in PEERS:
        role_parser = modes.add_parser(
            role, help=f"open {role.title()}'s chat terminal"
        )
        role_parser.add_argument("--port", type=int, default=8443)
    args = parser.parse_args()
    doctor()
    if args.mode == "doctor":
        return 0
    if args.mode == "demo":
        asyncio.run(demo(args.message))
    elif args.mode == "init":
        initialize(args.state)
        print(
            f"Identities created at {args.state}. Open Bob's terminal first, then Alice's."
        )
    else:
        if not 1 <= args.port <= 65535:
            raise LabError("Choose a port between 1 and 65535.")
        address = f"127.0.0.1:{args.port}"
        cmd = command(args.state, args.mode, address)
        if args.mode == "bob":
            print(
                f"Listening on {address}. Open Alice's terminal to connect.", flush=True
            )
        print(
            "Type a message and press Enter. Press Ctrl+D on an empty line to end the chat.",
            flush=True,
        )
        os.execvp(cmd[0], cmd)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (LabError, OSError) as exc:
        sys.exit(f"QuantumShield: {exc}")
    except KeyboardInterrupt:
        sys.exit(130)
