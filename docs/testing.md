# Testing

| What | How |
| --- | --- |
| [79 attacks](attacks.md) and 9 ordinary jobs | Against real PostgreSQL, Keycloak, Open Policy Agent and Gitea. The outcome is read from the shop database and from Gitea. |
| The attacks again, with controls removed | 41 entries, one at a time. The attacks that belong to an entry must then succeed, or the control is not tested or not needed. |
| Crashes and outages | The gateway is killed before the refund, and between the refund and the note about it. Another process finishes the call, and there is one refund. |
| The rules | Every input value and every limit is taken away, one at a time. This must never turn a "no" into a "yes". |
| The console | A real browser signs in, approves, rejects, stops an agent and signs out. |
| The containers | CI starts Compose, runs the demo and checks that the agent reaches the gateway and Keycloak, and nothing else. |

## What testing found

- **A task that named no orders gave access to all orders.** The first version passed all of its attacks and still had this hole. In Rego, `not x in input.list` is undefined when the list is missing, so the rule that should have refused never fired. This is why [a test](../tests/test_policy.py) now takes away every value.
- **A refund could slip into the next day.** Requested before midnight and approved after it, it did not count against the new budget.
- **Customer data could travel past the approver** in characters that no screen shows, and then again as a pattern of spaces and tabs.
- **`100.0` left a call stuck halfway.** JSON Schema accepts it as an integer, PostgreSQL does not.
- **The list of forbidden files knew 3 of 18 usual build files.** An agent could put a new `Makefile` into a pull request without a person. Now the [configuration](../policy/data.json) names the places that are open, and everything else is closed.
- **Signing out was only half done.** Keycloak still knew the person, so the next one at the same computer got in under that name without a password.

## Speed

Reading an order through the gateway took 3 to 8 ms at the median, in four runs of 480 calls on a laptop that was busy with other work too. It was measured one call after another, so it says nothing about many agents at once.

## Run it yourself

Python 3.12 is enough. The servers are downloaded once, with checked hashes, for macOS on Apple silicon and Linux on x86-64.

```sh
python3.12 -m venv .venv && .venv/bin/pip install -r dev/requirements.txt
.venv/bin/python -m dev.stand           # everything on http://127.0.0.1:8000
.venv/bin/python -m attacks.run         # attacks and ordinary work
.venv/bin/python -m attacks.ablation    # the same attacks with controls removed
.venv/bin/python -m dev.measure         # how long a call takes
.venv/bin/playwright install chromium && .venv/bin/python -m pytest
```
