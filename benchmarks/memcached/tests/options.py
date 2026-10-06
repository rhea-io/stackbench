#!/usr/bin/env python3
"""Restricted-capability startup must fail explicitly, before opening sockets."""
import os
import subprocess
import sys

result = subprocess.run([sys.argv[1]], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                        timeout=3, env=dict(os.environ, EVALSYNC_EXPERIMENT_ID='gate-test',
                                           EVALSYNC_CLIENT_ID='gate-test'))
assert result.returncode != 0 and b'configured evalsync requires blocking-call workers' in result.stdout

for options, expected in [
    (["-U", "11212"], "TCP cache only"),
    (["-s", "/tmp/unused-memcached-test.sock"], "TCP cache only"),
    (["-e", "/tmp/unused-memcached-test.memory"], "TCP cache only"),
    (["-o", "idle_timeout=1"], "TCP cache only"),
    (["-o", "sock_cookie_id=1"], "TCP cache only"),
    (["-d"], "fork capability"),
    (["-l", "::1"], "numeric IPv4"),
    (["-Z"], "not built with TLS support"),
    (["-o", "ext_path=/tmp/unused:1G"], "Illegal suboption"),
    (["-o", "proxy_config=/tmp/unused.lua"], "Illegal suboption"),
]:
    result = subprocess.run([sys.argv[1], "-l", "127.0.0.1"] + options,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
    assert result.returncode != 0, options
    assert expected in result.stdout.decode(), (options, result.stdout)
print("PASS: unsupported modes fail explicitly")
