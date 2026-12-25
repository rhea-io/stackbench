"""Transport-level regression tests for measurement history and barriers."""

import asyncio
import importlib
import pathlib
import threading
import time
import unittest
import uuid
from unittest.mock import patch

import zmq
import zmq.asyncio

from evalsync.aio.manager import ExperimentManager as AsyncManager
from evalsync.manager import ExperimentManager
from evalsync.proto.sync_pb2 import ServiceState, StateSync

LegacyAsyncManager = importlib.import_module("evalsync.async.manager").ExperimentManager


def unlink_channels(experiment_id):
    for suffix in ("STATE", "COMMAND"):
        pathlib.Path("/tmp", f"{experiment_id}-{suffix}").unlink(missing_ok=True)


def encode_state(state):
    return [b"", StateSync(state=state).SerializeToString()]


class TestSyncMeasurementHistory(unittest.TestCase):
    def test_fast_worker_history_and_two_worker_barrier(self):
        experiment_id = f"history-sync-{uuid.uuid4().hex}"
        manager = ExperimentManager(experiment_id, num_workers=2)
        context = zmq.Context()
        sockets = []
        try:
            for identity in ("fast", "slow"):
                socket = context.socket(zmq.DEALER)
                socket.setsockopt(zmq.LINGER, 0)
                socket.setsockopt(zmq.IDENTITY, identity.encode())
                socket.connect(f"ipc:///tmp/{experiment_id}-STATE")
                sockets.append(socket)
            for state in (
                ServiceState.READY,
                ServiceState.RUNNING,
                ServiceState.MEASURING,
                ServiceState.MEASURE_DONE,
                ServiceState.DONE,
            ):
                sockets[0].send_multipart(encode_state(state))
            with manager.state_cond:
                self.assertTrue(manager.state_cond.wait_for(
                    lambda: manager.connected_workers.get("fast") == ServiceState.DONE,
                    timeout=3,
                ))
            self.assertFalse(manager.all_workers_entered_measurement())
            self.assertEqual(manager.measurement_done_workers, {"fast"})
            manager.wait_for_measuring_done(timeout=0.1)

            completed = threading.Event()

            def wait_for_barrier():
                manager.wait_for_all_measuring(timeout=3)
                if manager.all_workers_entered_measurement():
                    completed.set()

            waiter = threading.Thread(target=wait_for_barrier)
            waiter.start()
            self.assertFalse(completed.wait(0.05))
            for state in (
                ServiceState.READY,
                ServiceState.RUNNING,
                ServiceState.MEASURING,
                ServiceState.DONE,
            ):
                sockets[1].send_multipart(encode_state(state))
            self.assertTrue(completed.wait(3))
            waiter.join(3)
            self.assertFalse(waiter.is_alive())
            with manager.state_cond:
                self.assertTrue(manager.state_cond.wait_for(
                    lambda: manager.connected_workers.get("slow") == ServiceState.DONE,
                    timeout=3,
                ))
            self.assertEqual(manager.measuring_workers, {"fast", "slow"})
            self.assertEqual(manager.measurement_done_workers, {"fast", "slow"})
        finally:
            for socket in sockets:
                socket.close()
            context.term()
            manager.cleanup()
            unlink_channels(experiment_id)

    def test_a_message_handled_before_the_thread_start_returns_is_kept(self):
        """The scheduler may run the state thread first: here it has handled a worker's
        message, or died of it, before the constructor goes on."""
        experiment_id = f"history-first-{uuid.uuid4().hex}"
        context = zmq.Context()
        socket = context.socket(zmq.DEALER)
        socket.setsockopt(zmq.LINGER, 0)
        socket.setsockopt(zmq.IDENTITY, b"early")
        start = threading.Thread.start

        def start_and_let_it_run(thread):
            workers = thread._target.__self__.connected_workers
            start(thread)
            socket.connect(f"ipc:///tmp/{experiment_id}-STATE")
            socket.send_multipart(encode_state(ServiceState.READY))
            deadline = time.monotonic() + 10
            while "early" not in workers and thread.is_alive():
                self.assertLess(time.monotonic(), deadline, "message not handled")
                thread.join(0.01)

        manager = None
        try:
            with patch.object(threading.Thread, "start", start_and_let_it_run):
                manager = ExperimentManager(experiment_id, num_workers=1)
            self.assertTrue(manager._thread.is_alive(), "the state thread died")
            manager.wait_for_all_workers(timeout=0)
            self.assertEqual(manager.connected_workers, {"early": ServiceState.READY})
        finally:
            socket.close()
            context.term()
            if manager:
                manager.cleanup()
            unlink_channels(experiment_id)

    def test_protocol_still_requires_measurement(self):
        for manager_class in (ExperimentManager, AsyncManager, LegacyAsyncManager):
            self.assertTrue(manager_class._is_invalid_transition(
                ServiceState.RUNNING, ServiceState.DONE,
            ))


class TestAsyncMeasurementHistory(unittest.IsolatedAsyncioTestCase):
    async def exercise_completion(self, manager_class, timing, explicit):
        experiment_id = f"history-async-{uuid.uuid4().hex}"
        options = {"enable_timing": timing} if manager_class is AsyncManager else {}
        manager = manager_class(experiment_id, num_workers=1, **options)
        context = zmq.asyncio.Context()
        socket = context.socket(zmq.DEALER)
        socket.setsockopt(zmq.LINGER, 0)
        socket.setsockopt(zmq.IDENTITY, b"worker")
        socket.connect(f"ipc:///tmp/{experiment_id}-STATE")
        try:
            await manager.start()
            states = [ServiceState.READY, ServiceState.RUNNING, ServiceState.MEASURING]
            if explicit:
                states.append(ServiceState.MEASURE_DONE)
            states.append(ServiceState.DONE)
            for state in states:
                await socket.send_multipart(encode_state(state))
            async with manager.state_cond:
                await asyncio.wait_for(manager.state_cond.wait_for(
                    lambda: manager.connected_workers.get("worker") == ServiceState.DONE
                ), timeout=3)
            # Both waits must detect a fast worker even after it is already DONE.
            await asyncio.wait_for(manager.wait_for_all_measuring(timeout=3), timeout=0.5)
            await asyncio.wait_for(manager.wait_for_measuring_done(timeout=3), timeout=0.5)
            self.assertTrue(manager.all_workers_entered_measurement())
            self.assertEqual(manager.measuring_workers, {"worker"})
            self.assertEqual(manager.measurement_done_workers, {"worker"})
            if manager_class is AsyncManager:
                self.assertFalse(manager.all_workers_measuring())
            if manager_class is AsyncManager and timing:
                info = manager.get_worker_timing("worker")
                self.assertIsNotNone(info.measurement_start_time)
                self.assertIsNotNone(info.measurement_end_time)
                self.assertGreaterEqual(info.measurement_duration, 0)
        finally:
            socket.close()
            context.term()
            await manager.cleanup()
            unlink_channels(experiment_id)

    async def test_explicit_and_merged_completion_with_and_without_timing(self):
        for timing in (False, True):
            for explicit in (False, True):
                with self.subTest(timing=timing, explicit=explicit):
                    await self.exercise_completion(AsyncManager, timing, explicit)

    async def test_legacy_async_completion(self):
        for explicit in (False, True):
            with self.subTest(explicit=explicit):
                await self.exercise_completion(LegacyAsyncManager, False, explicit)

    async def test_error_fallback_does_not_invent_measurement_history(self):
        experiment_id = f"history-error-{uuid.uuid4().hex}"
        manager = AsyncManager(experiment_id, num_workers=1, enable_timing=False)
        context = zmq.asyncio.Context()
        socket = context.socket(zmq.DEALER)
        socket.setsockopt(zmq.LINGER, 0)
        socket.setsockopt(zmq.IDENTITY, b"failed")
        socket.connect(f"ipc:///tmp/{experiment_id}-STATE")
        try:
            await manager.start()
            for state in (ServiceState.READY, ServiceState.ERROR):
                await socket.send_multipart(encode_state(state))
            async with manager.state_cond:
                await asyncio.wait_for(manager.state_cond.wait_for(
                    lambda: manager.connected_workers.get("failed") == ServiceState.ERROR
                ), timeout=3)
            await asyncio.wait_for(manager.wait_for_all_measuring(timeout=3), timeout=0.5)
            await asyncio.wait_for(manager.wait_for_measuring_done(timeout=3), timeout=0.5)
            self.assertFalse(manager.all_workers_entered_measurement())
            self.assertEqual(manager.measuring_workers, set())
            self.assertEqual(manager.measurement_done_workers, set())
        finally:
            socket.close()
            context.term()
            await manager.cleanup()
            unlink_channels(experiment_id)


if __name__ == "__main__":
    unittest.main()
