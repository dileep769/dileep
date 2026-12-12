"""Session-only transfers for the two-peer local lab."""

import asyncio
import base64
import hashlib
import json
import secrets
import tempfile
from pathlib import Path
from datetime import datetime, timezone


import quantumshield as qs

LIMIT = 5 * 1024**2
BLOCK = 6144


def manifest(meta):
    return b"QuantumShield-file-v1:" + json.dumps(meta, sort_keys=True).encode()


def sign(state, meta):
    with tempfile.TemporaryDirectory(dir=state) as folder:
        src, dst = Path(folder) / "manifest", Path(folder) / "sig"
        src.write_bytes(manifest(meta))
        qs.openssl(
            "pkeyutl",
            "-sign",
            "-rawin",
            "-inkey",
            state / meta["sender"] / "private.pem",
            "-in",
            src,
            "-out",
            dst,
        )
        return dst.read_bytes()


def verify(state, meta, signature, data):
    if len(data) != meta["size"] or hashlib.sha256(data).hexdigest() != meta["sha256"]:
        raise qs.LabError("File digest mismatch")
    with tempfile.TemporaryDirectory(dir=state) as folder:
        src, sig = Path(folder) / "manifest", Path(folder) / "sig"
        src.write_bytes(manifest(meta))
        sig.write_bytes(signature)
        qs.openssl(
            "pkeyutl",
            "-verify",
            "-rawin",
            "-certin",
            "-inkey",
            state / meta["recipient"] / "trusted-peer.pem",
            "-in",
            src,
            "-sigfile",
            sig,
        )


async def frame(tx, rx, payload):
    tx.stdin.write(b"file:" + base64.b64encode(payload) + b"\n")
    await tx.stdin.drain()
    line = await rx.stdout.readline()
    if not line.startswith(b"file:") or not line.endswith(b"\n"):
        raise qs.LabError("Incomplete file frame")
    return base64.b64decode(line[5:-1], validate=True)


async def transfer(chat, role, name, data, accounts):
    async with chat.lock:
        if not chat.connected:
            return {"error": "Connect first."}, 409
        if (
            len(chat.files) >= 30
            or sum(len(v[2]) for v in chat.files.values()) + len(data) > 4 * LIMIT
        ):
            return {"error": "Session full. Disconnect to clear all transfers."}, 409
        peer = qs.PEERS[role]
        tx, rx = getattr(chat, role), getattr(chat, peer)
        meta = dict(
            author=accounts[role],
            target=accounts[peer],
            id=secrets.token_hex(16),
            sender=role,
            recipient=peer,
            name=name,
            size=len(data),
            sha256=hashlib.sha256(data).hexdigest(),
            time=datetime.now(timezone.utc).isoformat(),
        )
        signature = await asyncio.to_thread(sign, chat.state, meta)
        try:
            async with asyncio.timeout(22):
                if await frame(tx, rx, manifest(meta)) != manifest(meta):
                    raise qs.LabError("Metadata mismatch")
                received_sig = await frame(tx, rx, signature)
                received = bytearray()
                for pos in range(0, len(data), BLOCK):
                    received.extend(await frame(tx, rx, data[pos : pos + BLOCK]))
        except BaseException:
            await chat._close()
            raise
        content = bytes(received)
        await asyncio.to_thread(verify, chat.state, meta, received_sig, content)
        chat.files[meta["id"]] = (meta, received_sig, content)
        return meta, 201


async def retrieve(chat, key):
    async with chat.lock:
        if key not in chat.files:
            return None
        meta, signature, data = chat.files[key]
        await asyncio.to_thread(verify, chat.state, meta, signature, data)
        return meta["name"], data
