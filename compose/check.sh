#!/bin/sh
# The container demo from the README, and the network boundary around the agent.
set -eu
out=$(docker compose run --rm -T dispatcher | docker compose run --rm -T agent)
echo "$out"
echo "$out" | grep -q "denied: order_out_of_scope"
test "$(echo "$out" | grep -c waiting_for_approval)" = 2

reach='
import os, socket, sys
def open_(host, port):
    try:
        socket.create_connection((host, port), 3).close()
        return True
    except OSError:
        return False
assert "DISPATCHER_SECRET" not in os.environ, "the agent must not be able to create tasks"
assert open_("gateway", 8000) and open_("keycloak", 8080), "the agent must reach the gateway"
found = [h for h, p in (("db", 5432), ("opa", 8181), ("gitea", 3000), ("1.1.1.1", 443)) if open_(h, p)]
sys.exit(f"the agent can reach {found}" if found else 0)
'
docker compose run --rm agent python -c "$reach"
# The same check from the gateway, so that a closed port is not mistaken for a boundary.
docker compose exec -T gateway python -c '
import socket
for target in (("db", 5432), ("opa", 8181), ("gitea", 3000)):
    socket.create_connection(target, 3).close()
'
docker compose exec -T gateway python -m taskgate.audit verify
echo "The agent reaches the gateway and Keycloak, and nothing else."
