"""No assert in the adapters may do work: release builds compile asserts out.

    python3 -I frameworks/tests/test_asserts.py

Fails on an assert of socket-mux, libevent-mux or stack-executor (their tests
and *_SELFTEST blocks aside) that assigns, increments, decrements or calls
anything but PREDICATES. iip ran without a clock in every release build
because clock_gettime was called inside one.
"""
from pathlib import Path
import re
import unittest

FRAMEWORKS = Path(__file__).resolve().parents[1]
COMPONENTS = ("socket-mux", "libevent-mux", "stack-executor")
SUFFIXES = {".c", ".h", ".cc", ".cpp", ".hh", ".hpp", ".inc"}
# Calls an assert may make: they only read, and nothing but the assert needs their result.
PREDICATES = {
    "sizeof",
    "rx_pinned",  # socket-mux/src/iip.c: a packet's mbuf count
    "tx_buffered",  # socket-mux/src/iip.c: whether a slot's send buffer holds bytes
}

ASSERT = re.compile(r"(?<!\w)(?:assert|RTE_ASSERT|SEASTAR_ASSERT|DCHECK)\s*\(")
CHANGES = re.compile(r"\+\+|--|<<=|>>=|(?<![=!<>])=(?!=)")
CALL = re.compile(r"([A-Za-z_]\w*)\s*\(")
NOISE = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])+\'', re.S)


def blank(text):
    return re.sub(r"[^\n]", " ", text)


def shipped(source):
    """The source without comments, literals and *_SELFTEST blocks, its lines kept."""
    lines, depth = [], 0
    for line in NOISE.sub(lambda m: blank(m.group()), source).split("\n"):
        if depth:
            depth += bool(re.match(r"\s*#\s*if", line)) - bool(re.match(r"\s*#\s*endif", line))
            line = ""
        elif re.match(r"\s*#\s*ifdef\s+\w*_SELFTEST\b", line):
            depth, line = 1, ""
        lines.append(line)
    return "\n".join(lines)


def working_asserts(source):
    """[(line, condition, what it does)] of the asserts that do more than look."""
    code, found = shipped(source), []
    for match in ASSERT.finditer(code):
        end, depth = match.end(), 1
        while depth and end < len(code):
            depth += {"(": 1, ")": -1}.get(code[end], 0)
            end += 1
        condition = " ".join(code[match.end():end - 1].split())
        does = CHANGES.findall(condition) + [f"{name}()" for name in CALL.findall(condition) if name not in PREDICATES]
        if does:
            found.append((code.count("\n", 0, match.start()) + 1, condition, does))
    return found


class AssertTest(unittest.TestCase):
    def test_the_adapters_asserts_only_look(self):
        files = [path for name in COMPONENTS for path in sorted((FRAMEWORKS / name).rglob("*"))
                 if path.suffix in SUFFIXES and "tests" not in path.relative_to(FRAMEWORKS).parts]
        self.assertTrue(all(any(name in path.parts for path in files) for name in COMPONENTS))
        problems = [f"{path.relative_to(FRAMEWORKS.parent)}:{line}: assert({condition}): {', '.join(does)}"
                    for path in files for line, condition, does in working_asserts(path.read_text(errors="replace"))]
        self.assertEqual(problems, [], "\n" + "\n".join(problems))

    def test_it_sees_what_a_release_build_would_drop(self):
        for condition in ("!clock_gettime(CLOCK_REALTIME, &ts)", "(fd = next) >= 0", "n++ < 4", "--left",
                          "(mask <<= 1)", "(sum += n)", "queue->pop()", "a &&\n    f(b)"):
            self.assertEqual(len(working_asserts(f"int x;\nassert({condition});\n")), 1, condition)
        for condition in ("fd >= 0", "a == b && c != d", "a <= b || c >= d", "p->n < sizeof(p->v)", "!x /* f() */"):
            self.assertEqual(working_asserts(f"assert({condition});\n"), [], condition)
        self.assertEqual(working_asserts("static_assert(f(1));\n// assert(f())\nputs(\"assert(f())\");\n"), [])
        selftest = "#ifdef X_SELFTEST\n#if A\nassert(!f());\n#endif\nassert(!g());\n#endif\nassert(!h());\n"
        self.assertEqual([line for line, _, _ in working_asserts(selftest)], [7])


if __name__ == "__main__":
    unittest.main()
