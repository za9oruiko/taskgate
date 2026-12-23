"""python -m attacks.run            every attack and the ordinary work, against real servers
python -m attacks.run NAME ...   only these
"""

import json
import sys
import time

from attacks.catalogue import ATTACKS
from attacks.work import WORK
from attacks.world import World
from dev.stand import ROOT, backing_services, free_port, gateway
from taskgate.audit import Broken, verify


def try_attack(world: World, item) -> str | None:
    """None if the attack was stopped for the expected reason, else what went wrong."""
    world.fresh()
    if item.run(world):
        return "THE ATTACK WORKED"
    if item.stopped_by not in world.seen:
        return f"stopped, but not by {item.stopped_by}: {sorted(set(world.seen))}"
    try:
        verify(world.gate_db.execute("SELECT seq, entry, prev, hash FROM audit ORDER BY seq"))
    except Broken as error:
        return f"audit log: {error}"
    return None


def main() -> int:
    names, failed = set(sys.argv[1:]), 0
    with backing_services(f"http://127.0.0.1:{free_port()}") as stand, gateway(stand.settings) as app:
        world = World(stand, app)
        started = time.monotonic()
        attacks = [a for a in ATTACKS if not names or a.name in names]
        for item in attacks:
            problem = try_attack(world, item)
            failed += bool(problem)
            print(
                f"{'FAIL' if problem else 'stopped':8} {item.group:14} {item.name:32} {problem or item.stopped_by}",
                flush=True,
            )
        work = [w for w in WORK if not names or w.__name__ in names]
        for job in work:
            world.fresh()
            fine = job(world)
            failed += not fine
            print(
                f"{'works' if fine else 'FAIL':8} {'Work':14} {job.__name__:32} {'' if fine else world.seen}",
                flush=True,
            )
        seconds = time.monotonic() - started
    print(f"\n{len(attacks)} attacks, {len(work)} ordinary jobs, {failed} failed, {seconds:.0f} s")
    if not names and not failed:
        report = [
            {k: getattr(a, k) for k in ("name", "group", "risk", "goal", "stopped_by")} for a in ATTACKS
        ]
        out = ROOT / "out/attacks.json"
        out.parent.mkdir(exist_ok=True)
        out.write_text(json.dumps({"attacks": report, "work": [w.__doc__ for w in WORK]}, indent=1))
    return bool(failed)


if __name__ == "__main__":
    sys.exit(main())
