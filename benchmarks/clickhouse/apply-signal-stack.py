#!/usr/bin/env python3
"""Preserve a caller's signal stack across ClickHouse thread status teardown."""
from pathlib import Path
import sys

root = Path(sys.argv[1])
p = root / 'src/Common/ThreadStatus.cpp'
s = p.read_text()
old = '''    ~ThreadStack()
    {
        /// The deadly signal handlers request SA_ONSTACK, so a signal delivered after this point would
        /// run on freed memory. The thread keeps executing thread_local destructors after this one.
        stack_t disable{};
        disable.ss_flags = SS_DISABLE;
        /// Darwin rejects a zero size even when disabling.
        disable.ss_size = getSize();
        if (sigaltstack(&disable, nullptr) != 0)
        {'''
new = '''    bool install()
    {
        stack_t description{};
        description.ss_sp = data;
        description.ss_size = getSize();
        if (sigaltstack(&description, &previous) != 0)
            return false;
        installed = true;
        return true;
    }

    ~ThreadStack()
    {
        /// Other runtimes may already own a signal stack on this thread. Restore it before
        /// freeing ours, since TLS destructors and foreign signal handlers can still execute.
        stack_t current{};
        bool restore_failed = false;
        if (installed)
        {
            if (sigaltstack(nullptr, &current) != 0)
                restore_failed = true;
            else if (!(current.ss_flags & SS_DISABLE) && current.ss_sp == data)
            {
                previous.ss_flags &= ~SS_ONSTACK;
                /// Darwin rejects a zero size even when disabling.
                if (previous.ss_flags & SS_DISABLE)
                    previous.ss_size = getSize();
                restore_failed = sigaltstack(&previous, nullptr) != 0;
            }
        }
        if (restore_failed)
        {'''
assert s.count(old) == 1
s = s.replace(old, new)
s = s.replace('Cannot disable the alternative signal stack, leaking it, {}', 'Cannot restore the alternative signal stack, leaking it, {}')
old = '''    void * getData() const { return data; }

private:
    void * data = nullptr;
};'''
new = '''private:
    void * data = nullptr;
    stack_t previous{};
    bool installed = false;
};'''
assert s.count(old) == 1
s = s.replace(old, new)
old = '''        stack_t altstack_description{};
        altstack_description.ss_sp = alt_stack.getData();
        altstack_description.ss_flags = 0;
        altstack_description.ss_size = ThreadStack::getSize();

        /// `SA_ONSTACK` is requested once for all deadly signals in `setupCommonDeadlySignalHandlers`;
        /// the kernel selects this stack at delivery time, so it may be installed afterwards.
        if (0 != sigaltstack(&altstack_description, nullptr))'''
new = '''        /// `SA_ONSTACK` is requested once for all deadly signals in `setupCommonDeadlySignalHandlers`;
        /// the kernel selects this stack at delivery time, so it may be installed afterwards.
        if (!alt_stack.install())'''
assert s.count(old) == 1
s = s.replace(old, new)
p.write_text(s)
