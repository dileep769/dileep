"""Measure standalone lab channels. Never change the live messenger policy."""

import asyncio, time, statistics, json, platform
from datetime import datetime, timezone
from chat_engine import QuantumChat
import quantumshield as qs
from transfers import transfer


def ms(start):
    return round((time.perf_counter() - start) * 1000, 3)


async def measure(rounds=5):
    rows = []
    for i in range(rounds):
        groups = [qs.GROUP, "X25519"]
        if i % 2:
            groups.reverse()
        for group in groups:
            c = QuantumChat(group)
            try:
                start = time.perf_counter()
                info = await c.start()
                setup = ms(start)
                start = time.perf_counter()
                await c.send("alice", "Q" * 128)
                delivery = ms(start)
                payload = bytes(256 * 1024)
                start = time.perf_counter()
                _, status = await transfer(
                    c,
                    "bob",
                    "sample.bin",
                    payload,
                    dict(alice="sample_a", bob="sample_b"),
                )
                if status != 201:
                    raise qs.LabError("Benchmark transfer failed")
                rows.append(
                    dict(
                        trial=i + 1,
                        group=info["Negotiated TLS1.3 group"],
                        setup_ms=setup,
                        message_ms=delivery,
                        file_ms=ms(start),
                    )
                )
            finally:
                await c.close()
    medians = {
        group: {
            k: round(statistics.median(r[k] for r in rows if r["group"] == group), 3)
            for k in ("setup_ms", "message_ms", "file_ms")
        }
        for group in (qs.GROUP, "X25519")
    }
    return dict(
        rows=rows,
        medians=medians,
        openssl=qs.openssl("version"),
        python=platform.python_version(),
        at=datetime.now(timezone.utc).isoformat(),
    )


if __name__ == "__main__":
    print(json.dumps(asyncio.run(measure()), indent=2))
