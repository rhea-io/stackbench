# Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
"""RDMA in a cell: the engine lives in the application (stacks/rdma), over the port's verbs device. The port keeps its
kernel driver and its address, by which the engine finds the device and rdma_cm the way to the peer. Nothing stays
behind: the kernel frees a process's queues and memory with it.

Its buffers are locked memory, 126 MiB for a load of 256 connections beside the device's queues, which a runner without
CAP_IPC_LOCK must allow (RLIMIT_MEMLOCK). They must fit the device's max_srq_wr and max_cqe: mtd ends at once where they
don't, and says what is needed and what the device has.
"""
from stacks import RDMA_MODULES, require

from parts import Stack


class Rdma(Stack):
    app_pins = True
    settings = dict(slots=32, spare=128)

    def server(self, given):
        slots, spare = given["stack"]["slots"], given["stack"]["spare"]
        require(1 <= slots <= 65535, f"stack: slots {slots} is not 1 to 65535")
        require(spare >= 0, f"stack: spare {spare} is negative")
        return dict(slots=slots, spare=spare)

    def host(self, given, native):
        driver = given["nic"]["driver"]
        require(driver == "mlx5_core", f"rdma is not known to run on a NIC of {driver} (only mlx5_core)")
        return dict(nic="kernel", modules=[[name] for name in RDMA_MODULES])


STACK = Rdma()
