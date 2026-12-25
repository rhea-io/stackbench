import time
import uuid

import pytest
from evalsync import ExperimentManager, ExperimentWorker


@pytest.fixture
def cleaned_up(request):
    """Has a manager or worker cleaned up after the test, passed or failed, the last one first.
    One left open can block a later test for good: a zmq context that Python's garbage
    collector finds in a cycle no longer knows its sockets, so it waits for them to close."""

    def register(participant):
        request.addfinalizer(participant.cleanup)
        return participant

    return register


def wait_until_measured(manager, worker_ids):
    """The manager learns a worker's state from its messages, some time after the worker's
    measure_end() returned, and refuses to stop a worker it has not seen start."""
    with manager.state_cond:
        assert manager.state_cond.wait_for(
            lambda: manager.measurement_done_workers.issuperset(worker_ids), timeout=5
        )


@pytest.mark.timeout(15)
def test_normal_flow(cleaned_up):
    experiment_id = f"{uuid.uuid4()}"

    manager = cleaned_up(ExperimentManager(experiment_id, 1, True))
    worker = cleaned_up(ExperimentWorker(experiment_id, "client", True))

    time.sleep(1)

    worker.ready()
    print("worker is ready")

    manager.wait_for_all_workers()
    manager.start_all()
    worker.wait_for_start()
    worker.measure_start()
    worker.measure_end()
    manager.stop_all()
    worker.wait_for_stop()


@pytest.mark.timeout(15)
def test_multiple_workers(cleaned_up):
    experiment_id = f"{uuid.uuid4()}"

    NUM_WORKERS = 10

    manager = cleaned_up(ExperimentManager(experiment_id, NUM_WORKERS, True))
    workers = [
        cleaned_up(ExperimentWorker(experiment_id, f"client-{i}", True))
        for i in range(NUM_WORKERS)
    ]

    time.sleep(1)

    for worker in workers:
        worker.ready()

    print("worker is ready")

    manager.wait_for_all_workers()
    manager.start_all()

    for worker in workers:
        worker.wait_for_start()
        worker.measure_start()

    for worker in workers:
        worker.measure_end()

    manager.stop_all()

    for worker in workers:
        worker.wait_for_stop()


@pytest.mark.timeout(15)
def test_multiple_group_of_workers(cleaned_up):
    experiment_id = f"{uuid.uuid4()}"

    NUM_WORKERS = 10
    NUM_GROUP1 = 3

    GROUP1 = [f"client-{i}" for i in range(NUM_GROUP1)]
    GROUP2 = [f"client-{i}" for i in range(NUM_GROUP1, NUM_WORKERS)]

    manager = cleaned_up(ExperimentManager(experiment_id, NUM_WORKERS, True))
    workers = [
        cleaned_up(ExperimentWorker(experiment_id, f"client-{i}", True))
        for i in range(NUM_WORKERS)
    ]

    time.sleep(1)

    for worker in workers[:NUM_GROUP1]:
        worker.ready()

    manager.wait_for_workers(GROUP1)
    manager.start_workers(GROUP1)

    for worker in workers[:NUM_GROUP1]:
        worker.wait_for_start()
        worker.measure_start()

    for worker in workers[:NUM_GROUP1]:
        worker.measure_end()

    wait_until_measured(manager, GROUP1)
    manager.stop_workers(GROUP1)
    for worker in workers[:NUM_GROUP1]:
        worker.wait_for_stop()

    for worker in workers[NUM_GROUP1:]:
        worker.ready()

    manager.wait_for_workers(GROUP2)
    manager.start_workers(GROUP2)
    for worker in workers[NUM_GROUP1:]:
        worker.wait_for_start()
        worker.measure_start()

    for worker in workers[NUM_GROUP1:]:
        worker.measure_end()

    wait_until_measured(manager, GROUP2)
    manager.stop_workers(GROUP2)
    for worker in workers[NUM_GROUP1:]:
        worker.wait_for_stop()
