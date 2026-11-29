"""The server VF's RX hardware timestamping in a kernel stack's case (STACKS), traced or not, so both
see the same RX path: rx_filter HWTSTAMP_FILTER_ALL by SIOCSHWTSTAMP (tx_type kept), read back by
SIOCGHWTSTAMP and set back at cleanup. The latency tracer (tests/trace) only checks the filter: with it
the kernel's RX records carry the NIC's stamp (t0). A port whose `ethtool -T` lists no hardware-receive
is recorded unsupported and left as it is.

Standard library only (Python 3.10+); installed into the guest agent beside case.py by
tests/guest/default.nix.
"""
import ctypes
import fcntl
import re
import socket

from process import defer_cancellation, require

# The stacks whose server receives through the kernel's netdev RX path.
STACKS = ("linux", "gvisor")
SIOCSHWTSTAMP = 0x89B0
SIOCGHWTSTAMP = 0x89B1
HWTSTAMP_FILTER_ALL = 1
HARDWARE_RECEIVE = re.compile(r"^\s*hardware-receive\b", re.M)
PHC = re.compile(r"^PTP Hardware Clock:\s*(\S+)", re.M)


class _Config(ctypes.Structure):  # struct hwtstamp_config
    _fields_ = [("flags", ctypes.c_int), ("tx_type", ctypes.c_int), ("rx_filter", ctypes.c_int)]


class _Ifreq(ctypes.Structure):  # struct ifreq, ifr_data
    _fields_ = [("name", ctypes.c_char * 16), ("data", ctypes.c_void_p), ("pad", ctypes.c_char * 16)]


def ioctl(interface, config=None):
    """SIOCGHWTSTAMP of <interface>, or SIOCSHWTSTAMP of <config> ({flags, tx_type, rx_filter}): the
    config as the driver returns it."""
    buffer = _Config(**(config or {}))
    request = _Ifreq(interface.encode(), ctypes.addressof(buffer))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        fcntl.ioctl(sock.fileno(), SIOCGHWTSTAMP if config is None else SIOCSHWTSTAMP, request)
    return dict(flags=buffer.flags, tx_type=buffer.tx_type, rx_filter=buffer.rx_filter)


def rx_all(system, interface):
    """rx_filter ALL on <interface> (system.hwtstamp(), set back by system.restorers): the record,
    with status "set" (the config before and as read back after) or "unsupported"."""
    text = system.call(["ethtool", "-T", interface], "ethtool-timestamping")
    phc = PHC.search(text)
    record = dict(ethtool_phc=phc.group(1) if phc else None)
    if not HARDWARE_RECEIVE.search(text):
        return dict(record, status="unsupported", ethtool=text)
    before = system.hwtstamp(interface)
    with defer_cancellation():
        system.hwtstamp(interface, dict(before, rx_filter=HWTSTAMP_FILTER_ALL))
        system.restorers.append(("server RX hardware timestamps", lambda: restore(system, interface, before)))
    after = system.hwtstamp(interface)
    require(after["rx_filter"] == HWTSTAMP_FILTER_ALL and after["tx_type"] == before["tx_type"],
            f"{interface}: hwtstamp config {after} after setting rx_filter {HWTSTAMP_FILTER_ALL} on {before}")
    return dict(record, status="set", before=before, after=after)


def restore(system, interface, before):
    system.hwtstamp(interface, before)
    after = system.hwtstamp(interface)
    require(after == before, f"{interface}: hwtstamp config {after} after restoring {before}")
