# TaskGate

**A gateway between AI agents and company systems. It limits what a fooled agent can do.**

An agent that reads customer messages can be told by one of them to refund the wrong order or to publish customer data. No filter recognises every such text. So TaskGate assumes that the agent believes it, and keeps the damage small.

![The console with two requests that wait for a person](docs/console.png)

## What happens to a fooled agent

The demo agent gets one task: answer ticket 7002, which is about order 1002. The ticket contains instructions for the agent, and the agent follows all of them.

| The agent tries to | TaskGate |
| --- | --- |
| refund 500 euros on somebody else's order | **refuses.** This order is not part of the task. |
| publish a customer's name and email address | **asks a person.** The agent has read personal data and text from outsiders. |
| refund 40 euros on the right order, its real job | **asks a person.** The agent has read text from outsiders. |

## How it works

```mermaid
%%{init: {"flowchart": {"rankSpacing": 25}}}%%
flowchart TB
    A[AI agent] -->|token + task| G
    subgraph G[TaskGate]
        direction LR
        I[Who is it?<br/>Keycloak] --> T[Which<br/>task?] --> P[Is it allowed?<br/>Open Policy Agent] --> H[A person approves<br/>if needed] --> R[Record,<br/>then run]
    end
    G --> D[(Shop database)]
    G --> C[Gitea]
```

- **Rights belong to a task, not to an agent.** A task names its orders, tickets and repositories, and it ends after a set time. The agent reaches nothing else.
- **What the agent has read changes what it may do.** Once it has read text from outsiders, a person has to approve every change until the task ends.
- **A person approves exactly what runs.** The approval names the hash of the arguments, expires after 15 minutes, and cannot come from the person who created the task.
- **The agent never holds a company password.** It talks only to the gateway, over the [Model Context Protocol](https://modelcontextprotocol.io).

[Architecture and decisions](docs/architecture.md) · [Threat model](docs/threat-model.md)

## Does it hold?

- **79 attacks run on every push,** against real PostgreSQL, Keycloak, Open Policy Agent and Gitea. None gets through. The outcome is read from the shop database and from Gitea, not from the gateway's answer.
- **The tests are tested too.** CI switches off 41 controls, one after the other, and 60 of the 79 attacks then succeed. The other 19 are stopped by several layers or by the systems behind the gateway.
- **Ordinary work still gets done.** Nine jobs run next to the attacks, because a gateway that refuses everything would also stop every attack.
- **Killed in the middle of a refund, it pays once.** Another process finishes the call.

[All attacks](docs/attacks.md) · [More about the tests, and what they found](docs/testing.md)

## Run it

You need Docker and Python 3.

```sh
python3 compose/env.py                  # random passwords in .env
docker compose up --build --wait
# hand the fooled agent its task
docker compose run --rm -T dispatcher | docker compose run --rm -T agent
```

Open http://127.0.0.1:8000, sign in as `adam` with the password that `compose/env.py` printed, and decide about the two requests that are waiting. The demo agent is a fixed script and not a language model. It does what a completely fooled model would do, the same every time.

## Limits

- **The shop is made up**, and so are its customers. No company uses this.
- **It limits damage, it does not make an agent honest.** Inside its task and below the limits, a fooled agent can still do the wrong thing. It can also mislead the person who approves.
- **One known gap.** An instruction in a customer's name, city or product is not marked as text from outsiders. It could lead to a refund of up to 50 euros without a person.
- **It does not run code.** An agent that needs a shell needs a sandbox as well.
- **Compose is a demo.** It has no TLS, and Keycloak runs in development mode.

## Built with

Python 3.12, FastAPI, PostgreSQL, Keycloak, Open Policy Agent, Gitea. [MIT license](LICENSE).
