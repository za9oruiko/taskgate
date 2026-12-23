import pytest

from attacks.world import World
from dev.stand import backing_services, free_port, gateway


@pytest.fixture(scope="session")
def stand():
    with backing_services(f"http://127.0.0.1:{free_port()}") as services:
        yield services


@pytest.fixture(scope="session")
def running(stand):
    with gateway(stand.settings) as app:
        yield World(stand, app)


@pytest.fixture
def world(running):
    running.fresh()
    return running
