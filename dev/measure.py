"""python -m dev.measure     what the gateway costs in time, one call after another, all on one machine"""

import statistics
import time

import httpx

from attacks.world import World
from dev.stand import backing_services, free_port, gateway


def show(name: str, seconds: list[float]) -> None:
    cuts = statistics.quantiles(seconds, n=100)
    print(f"{name:48} median {cuts[49] * 1000:5.1f} ms   p95 {cuts[94] * 1000:5.1f} ms   n={len(seconds)}")


def timed(job, *args, **kwargs) -> float:
    start = time.perf_counter()
    job(*args, **kwargs)
    return time.perf_counter() - start


def main() -> None:
    with backing_services(f"http://127.0.0.1:{free_port()}") as stand, gateway(stand.settings) as app:
        world = World(stand, app)
        query = "SELECT api.order_get(1001)"
        show(
            "read the order in the database, no gateway",
            [timed(world.shop_db.execute, query) for _ in range(500)],
        )
        reads, writes, refused = [], [], []
        for _ in range(12):  # A new task every 50 calls keeps this below the limit of calls per minute
            world.fresh()
            handle = world.task()
            reads += [timed(world.call, handle, "order_get", order_id=1001) for _ in range(40)]
            refund = {"order_id": 1001, "reason": "Broken"}
            writes += [
                timed(world.call, handle, "refund_create", amount_cents=c, **refund) for c in range(1, 11)
            ]
            refused += [timed(world.call, handle, "order_get", order_id=1002) for _ in range(4)]
        show("read an order through the gateway", reads)
        show("refund through the gateway", writes)
        show("refused call", refused)
        body = {"input": {}}
        url = f"{stand.settings.opa_url}/v1/data/taskgate/decision"
        with httpx.Client(trust_env=False) as http:
            show("policy decision alone", [timed(http.post, url, json=body) for _ in range(500)])


if __name__ == "__main__":
    main()
