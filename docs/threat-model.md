# Threat model

## What is protected

Money (refunds), customer data, source code, the build pipeline, and the ability to find out later what happened.

## Who attacks

| Attacker | What they can do | Assumption |
|---|---|---|
| An outsider | Write a ticket or an issue that the agent reads | The model obeys them completely |
| A hijacked agent | Call any tool with any arguments, in any order, in parallel | It has its own token and the handle of its task |
| A program with a different token | Send requests to the gateway | Keycloak itself is not broken |
| An employee | Sign in to the console | One person acts alone |

## Where trust changes

- **Agent to gateway.** Nothing from the agent is believed except what its token proves.
- **Company text to agent.** Tickets and issues are data from strangers. They mark the task.
- **Gateway to person.** The console shows text from the agent. It is set as text, never as HTML, and characters that a person cannot see are refused before they get there.
- **Agent network to company network.** In the Compose demo the agent container reaches the gateway and Keycloak only. CI checks that the database, the policy server, Gitea and the internet do not answer it.

## What remains

- **Wrong but allowed.** A hijacked agent can refund up to 50 euros of the order in its task, if it has not read any untrusted text. Three limits bound this: one task, the paid amount, and 1,000 euros per agent and day.
- **Answers to the agent.** The gateway does not control what the agent tells the user, or what its model provider sees. Text the agent has read is outside by then.
- **One agent, two tasks.** The gateway keeps the labels of two tasks apart. A program that carries text from one task into the other does not. Use one process per task.
- **A stolen token with its handle** works from any machine until the token expires, at most five minutes. Binding tokens to a key (DPoP) would close this.
- **A code in plain sight.** An agent can agree on a code with its attacker, such as the choice of words or the number of blank lines. The checks remove the ways that a screen does not show. No approver can see the rest.
- **The fields of the shop are trusted.** Product, customer name and city do not mark a task as untrusted, although a customer typed some of them. An instruction in a customer name would be read without the mark, and a refund up to 50 euros could follow.
- **A tired approver.** Three waiting requests per task, reasons in plain words and a deadline help. They do not replace attention. For a code change the console shows the complete new files and not the difference.
- **Roles are read at sign-in.** Removing a role in Keycloak takes effect when the console session ends, after one hour at most.
- **A flood of refused calls.** Decided calls are limited per minute. Calls that are refused before the policy, for example with wrong arguments, are not, and each one adds a log entry. A limit on requests belongs in the proxy in front of the gateway.
- **Secrets in ordinary files** are removed by the shape of well-known credentials. Unusual ones pass.
- **Code in a pull request may run in CI before anybody has read it.** Build files are closed to agents, but a test is code as well. CI should have no credentials for the branches of agents.
- **A full takeover of the gateway** opens what its credentials open: refunds up to the paid amount, single orders and tickets, and branches in the repositories. Not the main branch, not the customers table and not old log entries.
- **Issues are found by their ID among the newest 50.** If a call to open an issue fails without an answer and 50 other issues arrive before the retry, it is opened twice.
