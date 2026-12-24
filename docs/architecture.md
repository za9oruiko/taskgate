# Architecture and decisions

## One call

1. **Identity.** Keycloak issues a token to the agent for five minutes. The gateway checks signature, issuer, audience, expiry and role. A token for another service is refused, even if Keycloak signed it.
2. **Task.** The header `X-Task-Handle` names the task. The handle is a random secret, stored as a hash, and works only together with the token of the agent it was made for.
3. **Arguments.** They must match the schema of the tool. Unknown fields, invisible characters and unusual path spellings are refused. Repeated blanks in titles, reasons and issue texts become one, and the console marks tabs and trailing blanks in code.
4. **Facts.** The gateway reads what the policy needs from the source, for example how much of the order can still be refunded. It does not ask the agent.
5. **Decision.** Open Policy Agent answers allow, review or deny, with reasons. No clear answer means no.
6. **Record.** The decision is committed together with its log entry, before anything happens.
7. **Run.** The call goes to the company system with the call ID.
8. **Record.** The outcome and what the task has now read are committed before the agent gets the answer.

## Decisions

**Tools are written by hand.** There is no generic HTTP or shell tool, and the gateway does not forward tools from other MCP servers. A tool description from a third party is text that the model obeys, and it can change after somebody checked it. The price is code for each new tool.

**Rules in Rego, state in PostgreSQL.** The rules are in [one file](../policy/taskgate.rego), the limits in [another](../policy/data.json), and a change to either is a pull request. The log stores a hash of both with every decision. The policy server knows no history, so the gateway sends the totals with each question.

**Budgets are held by row locks.** The rows of the task and the agent stay locked from reading the totals until the decision is stored. Without the lock, twelve refunds sent at the same moment all see an unused limit, and [the test](../attacks/ablation.py) shows that they do. The price is that decisions for one agent happen one after another.

**No queue product.** Unfinished calls are rows with a lease. A process that finds an expired lease takes the call over with `SKIP LOCKED`. Repeating is safe because each company system recognises the call ID: the refund has a unique request ID, the branch is named after the call, and the issue carries the ID in its text. After five attempts the call is marked `unknown`, its money still counts against the budget, and a person has to look.

**Labels instead of detection.** A filter that looks for malicious text fails on the one text it does not know. A label needs no such judgement: `ticket_read` always returns text from outsiders, so it always marks the task. The price is more approvals. A support agent that reads tickets will ask for each refund.

**Open places instead of forbidden files.** An agent may propose changes to source code, tests and documents, and the configuration names these places. Pipelines, build files and the list of reviewers are closed because they are not named. The price is an entry for each new place.

**The database repeats the most important checks.** A trigger refuses to run a call that the creator of the task approved, and it refuses any change to the recorded arguments. The shop refuses a refund above the paid amount. The role of the gateway cannot change or delete log entries.

**SQL written by the agent runs as a role that can read two views.** The gateway does not look for forbidden words in the query. The role has no other rights, the transaction is read-only, a cursor accepts one statement, and time and size are limited.

## The log

Every entry contains the hash of the one before it. That shows a changed or missing entry in the middle. It does not show that the end was cut off, or that somebody with full rights wrote the whole log again. For this, `taskgate.audit sign` signs the newest entry. Store the result where the database administrator cannot reach it, and `taskgate.audit verify` compares the log with it.

Entries hold IDs, amounts and paths. Free text, such as the reason of a refund or the SQL of a report, appears as a hash and a length. The arguments themselves are in the table `calls`, because a person has to see them and recovery needs them.

## Parts

| Path | Content |
|---|---|
| `taskgate/gate.py` | The path above, approvals and recovery |
| `taskgate/tools.py` | The complete list of tools and the checks on arguments |
| `taskgate/connectors.py` | The only code that touches company systems |
| `taskgate/mcp_server.py`, `console.py` | The doors for agents and for people |
| `policy/` | Rules, limits, and the files that are open to agents |
| `company/` | The made-up shop and its repositories |
| `attacks/` | Attacks, ordinary work, and the removal of controls |
| `dev/` | Starts the real servers without Docker |
