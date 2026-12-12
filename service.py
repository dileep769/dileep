"""Private, in-memory rooms. All operations run on one asyncio loop."""

import asyncio, time, atexit, threading, secrets
from datetime import datetime, timezone
from chat_engine import QuantumChat
from benchmark import measure, ms
from transfers import transfer, retrieve
import quantumshield as qs

TTL = 1800


class Problem(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


class Room:
    def __init__(self, pair):
        self.accounts = dict(zip(("alice", "bob"), pair))
        self.chat = QuantumChat()
        self.id = secrets.token_hex(16)
        self.history = []
        self.touched = time.monotonic()
        self.setup = 0

    def snapshot(self):
        return dict(
            room=self.id,
            handshake=self.chat.handshake,
            setup=self.setup,
            history=self.history.copy(),
            files=[v[0] for v in self.chat.files.values()],
            expires=max(0, int(TTL - (time.monotonic() - self.touched))),
        )


class Hub:
    def __init__(self):
        self.rooms = {}
        self.lock = asyncio.Lock()
        self.running = False

    async def clean(self, all_rooms=False):
        async with self.lock:
            for pair, r in list(self.rooms.items()):
                if (
                    all_rooms
                    or time.monotonic() - r.touched >= TTL
                    or not r.chat.connected
                ):
                    self.rooms.pop(pair)
                    await r.chat.close()

    async def clock(self):
        while True:
            await asyncio.sleep(15)
            await self.clean()

    async def bench(self):
        if self.running:
            raise Problem("Another benchmark is running.", 409)
        self.running = True
        try:
            return await measure()
        finally:
            self.running = False

    async def act(self, user, peer, action, rid=None, value=None):
        pair = tuple(sorted((user, peer)))
        await self.clean()
        async with self.lock:
            r = self.rooms.get(pair)
            if action == "connect" and not r:
                if len(self.rooms) >= 8:
                    raise Problem("All eight lab channels are busy.", 409)
                r = Room(pair)
                t = time.perf_counter()
                await r.chat.start()
                r.setup = ms(t)
                self.rooms[pair] = r
            if not r:
                if action == "state":
                    return {"room": None}
                raise Problem("Open the conversation again.", 409)
            if action == "state" or action == "connect":
                return r.snapshot()
            if r.id != rid:
                raise Problem("The channel changed. Reopen this conversation.", 409)
            role = "alice" if r.accounts["alice"] == user else "bob"
            if action == "close":
                self.rooms.pop(pair)
                await r.chat.close()
                return {"room": None}
            t = time.perf_counter()
            if action == "message":
                await r.chat.send(role, value)
                r.history.append(
                    dict(
                        author=user,
                        text=value,
                        ms=ms(t),
                        at=datetime.now(timezone.utc).isoformat(),
                    )
                )
                r.history = r.history[-200:]
            elif action == "upload":
                name, data = value
                result, code = await transfer(r.chat, role, name, data, r.accounts)
                if code != 201:
                    raise Problem(result["error"], code)
                r.touched = time.monotonic()
                return {"file": result, "ms": ms(t)}
            elif action == "download":
                record = r.chat.files.get(value)
                if (
                    not record
                    or record[0]["id"] != value
                    or record[0]["target"] != user
                    or record[0]["author"] != peer
                ):
                    raise Problem("File unavailable to this account.", 404)
                return await retrieve(r.chat, value)
            else:
                raise Problem("Unknown operation.")
            r.touched = time.monotonic()
            return r.snapshot()


hub = Hub()
loop = asyncio.new_event_loop()
thread = threading.Thread(target=loop.run_forever, daemon=True)
thread.start()
timer = asyncio.run_coroutine_threadsafe(hub.clock(), loop)


def run(coro):
    task = asyncio.run_coroutine_threadsafe(coro, loop)
    try:
        return task.result(60)
    except TimeoutError:
        task.cancel()
        raise Problem("Operation timed out. Reconnect and retry.", 504)


@atexit.register
def stop():
    timer.cancel()
    try:
        run(hub.clean(True))
    finally:
        loop.call_soon_threadsafe(loop.stop)
        thread.join(3)
        if not thread.is_alive():
            loop.close()
