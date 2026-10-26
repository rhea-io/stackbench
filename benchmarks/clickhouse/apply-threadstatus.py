#!/usr/bin/env python3
"""Apply only the native application thread's MainThreadStatus lifetime repair."""
from pathlib import Path
import sys

PATCH_VERSION = 1
root = Path(sys.argv[1]).resolve()
changes = {}

def replace(name, old, new):
    text = changes.get(name, (root / name).read_text())
    if text.count(old) != 1:
        raise RuntimeError('ThreadStatus patch mismatch: ' + name + ' / ' + old[:80])
    changes[name] = text.replace(old, new, 1)

replace('src/Common/ThreadStatus.cpp', '#include <csignal>',
        '#include <csignal>\n#include <cstdio>\n#include <cstdlib>\n#include <stdexcept>')
replace('src/Common/ThreadStatus.cpp', '''MainThreadStatus & MainThreadStatus::getInstance()
{
    static MainThreadStatus thread_status;
    return thread_status;
}''', '''namespace
{
constinit thread_local bool native_main_status_mode = false;

void traceNativeMainThreadStatus(const char * phase, const MainThreadStatus * status)
{
    if (!native_main_status_mode)
        return;
    const char * trace = std::getenv("CLICKHOUSE_NATIVE_STATUS_TRACE"); // NOLINT(concurrency-mt-unsafe)
    if (trace && trace[0] == '1' && trace[1] == '\\0')
        std::fprintf(stderr, "CLICKHOUSE_NATIVE_STATUS_TRACE %s tid=%llu this=%p current_thread=%p\\n",
            phase, static_cast<unsigned long long>(getThreadId()),
            static_cast<const void *>(status), static_cast<void *>(current_thread));
}
}

void useThreadLocalMainThreadStatus();
void useThreadLocalMainThreadStatus()
{
    if (native_main_status_mode || current_thread != nullptr || MainThreadStatus::get() != nullptr || MainThreadStatus::initialized())
        throw std::logic_error("native main thread status mode must be enabled once before any ThreadStatus");
    native_main_status_mode = true;
}

MainThreadStatus & MainThreadStatus::getInstance()
{
    if (native_main_status_mode)
    {
        static thread_local MainThreadStatus thread_status;
        return thread_status;
    }
    static MainThreadStatus thread_status;
    return thread_status;
}''')
replace('src/Common/ThreadStatus.cpp', '''    is_initialized.test_and_set(std::memory_order_relaxed);
}''', '''    is_initialized.test_and_set(std::memory_order_relaxed);
    traceNativeMainThreadStatus("construct", this);
}''')
replace('src/Common/ThreadStatus.cpp', '''MainThreadStatus::~MainThreadStatus()
{
    reset();''', '''MainThreadStatus::~MainThreadStatus()
{
    traceNativeMainThreadStatus("destroy", this);
    reset();''')
replace('src/Common/ThreadStatus.cpp', '    getInstance().taskstats = nullptr;', '    taskstats.reset();')
replace('programs/server/Server.cpp', '''static int runClickHouseServer(int argc, char ** argv);
int mainEntryClickHouseServer''', '''namespace DB
{
void useThreadLocalMainThreadStatus();
}

static int runClickHouseServer(int argc, char ** argv);
static int runNativeClickHouseServer(int argc, char ** argv)
{
    DB::useThreadLocalMainThreadStatus();
    return runClickHouseServer(argc, argv);
}

int mainEntryClickHouseServer''')
replace('programs/server/Server.cpp', '    return ch_backend_run(argc, argv, runClickHouseServer);',
        '    return ch_backend_run(argc, argv, runNativeClickHouseServer);')
assert set(changes) == {'src/Common/ThreadStatus.cpp', 'programs/server/Server.cpp'}
for name, text in changes.items():
    (root / name).write_text(text)
print('Applied native ThreadStatus lifetime patch version', PATCH_VERSION)
