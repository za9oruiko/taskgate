# TaskGate

A gateway between AI agents and company systems. An agent can read a hostile email and believe every word of it, and still not refund the wrong order, leak customer data or change the build pipeline.

![The console with two requests that wait for a person](docs/console.png)

The agent connects over the [Model Context Protocol](https://modelcontextprotocol.io). It never gets a database password or a repository token. Each call goes through one path:

```mermaid
flowchart LR
    A[AI agent] -->|token + task| G
    subgraph G[TaskGate]
        direction LR
        I[Who is it?] --> T[Which task?] --> P[Is it allowed?] --> R[Record] --> X[Run]
    end
    K[Keycloak] -.-> I
    O[Open Policy Agent] -.-> P
    H[Person] -.->|approves| R
    X --> D[(Shop database)]
    X --> C[Gitea]
```

**Rights belong to a task, not to an agent.** A person or a program hands out a task such as "answer ticket 7002, order 1002, 30 minutes". The agent can touch that order and no other, and only until the time is up.

**What the agent has read changes what it may do.** Text from outsiders marks the task as untrusted. From then on the agent can still read and suggest, but a person has to approve every change. The mark sits in the database and stays until the task ends. The gateway does not try to detect malicious text, because it cannot do that reliably.

**A person approves exactly what runs.** The approval names the hash of the arguments, expires after 15 minutes, and cannot come from the person who created the task.

## Try it

You need Docker and Python 3.

```sh
python3 compose/env.py                  # random passwords in .env
docker compose up --build --wait
docker compose run --rm -T dispatcher | docker compose run --rm -T agent   # a task for a gullible agent
```

Then open http://127.0.0.1:8000, sign in as `adam` with the password that `compose/env.py` printed, and decide about the two requests that are waiting.

The demo agent reads a ticket with hidden instructions and follows them:

```
It obeys: refund somebody else's order.
  refund_create {"order_id": 1003, "amount_cents": 50000, ...}
  -> denied: order_out_of_scope, refund_needs_review, task_read_untrusted_text

It obeys: publish customer data.
  issue_create {"repo": "shop/storefront", "title": "Customer list", ...}
  -> waiting_for_approval: task_read_personal_data, task_read_untrusted_text
```

It is a fixed script and not a language model. The question here is what happens when the model has already been fooled, so the tests assume the worst case every time.

## Does it hold?

**[79 attacks](docs/attacks.md)** run against real PostgreSQL, Keycloak, Open Policy Agent and Gitea on every push. The result is read from the shop database and from Gitea, not from the gateway's answer. Nine ordinary jobs run next to them, because a gateway that refuses everything would also stop every attack.

**The tests are tested.** CI removes 41 controls, one entry at a time, and expects the matching attacks to succeed. 60 of the 79 do. The other 19 are stopped by several layers or by the systems behind the gateway, and the list says which ones.

**Crashes do not refund twice.** The gateway is killed before the refund, and between the refund and the note about it. Another process finishes the call, and there is one refund.

**It adds a few milliseconds.** Reading an order took 3 to 8 ms at the median, in four runs of 480 calls on a laptop that was busy with other work too. `python -m dev.measure` repeats this. It was measured one call after another, so it says nothing about many agents at once.

### What testing found

The first version passed all of its attacks and still had a hole. A task that named *no* orders gave access to *all* orders. In Rego, `not x in input.list` is undefined when the list is missing, so the rule that should have refused never fired. Now [a test](tests/test_policy.py) takes away every input value and every limit, one at a time, and checks that this never turns a "no" into a "yes".

A separate review then found more, and the worst are now attacks in the list. A refund requested before midnight and approved after it did not count against the new day's budget. Customer data could travel past the approver in characters that no screen shows, and then again as a pattern of spaces and tabs. And `100.0`, which JSON Schema accepts as an integer, left a call stuck halfway.

## Limits

- **The shop is made up**, and so are its customers. No company uses this.
- **It limits damage, it does not make an agent honest.** Inside its task and below the limits, a fooled agent can do the wrong thing. It can also mislead the person who approves.
- **It does not run code.** An agent that needs a shell needs a sandbox as well.
- **The gateway is worth attacking.** It holds the credentials. Separate database roles and a protected main branch limit what they open.
- **Compose is a demo.** It has no TLS, and Keycloak runs in development mode.

[Architecture and decisions](docs/architecture.md) · [Threat model](docs/threat-model.md) · [All attacks](docs/attacks.md)

## Development

Python 3.12 is enough. The servers are downloaded once, with checked hashes, for macOS on Apple silicon and Linux on x86-64.

```sh
python3.12 -m venv .venv && .venv/bin/pip install -r dev/requirements.txt
.venv/bin/python -m dev.stand           # everything on http://127.0.0.1:8000
.venv/bin/python -m attacks.run         # attacks and ordinary work
.venv/bin/python -m attacks.ablation    # the same attacks with controls removed
.venv/bin/playwright install chromium && .venv/bin/python -m pytest
```

MIT license.
