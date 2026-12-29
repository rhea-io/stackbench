from pathlib import Path
import runpy
import unittest


definitions = runpy.run_path(str(Path(__file__).resolve().parents[2] / "jemalloc-unreachable.py"))["definitions"]


class Definitions(unittest.TestCase):
    def test_declarations_comments_and_debug_info(self):
        ir = """declare void @external()
; define void @comment() {
define hidden void @first(ptr %arg) local_unnamed_addr #0 !dbg !9 {
entry:
  #dbg_value(ptr %arg, !10, !DIExpression(), !11)
  unreachable, !dbg !12 ; end
}
define void @second() {
  tail call void @llvm.dbg.value(metadata i32 0, metadata !13, metadata !DIExpression()), !dbg !14
  unreachable
}
define void @ordinary() {
  ret void, !dbg !15
}
"""
        self.assertEqual(definitions(ir), {"first": True, "second": True, "ordinary": False})
        self.assertEqual(definitions("declare void @external()"), {})

    def test_no_other_instructions(self):
        for body in ("call void @abort()\nunreachable", "call void @llvm.debugtrap()\nunreachable",
                     "br label %end\nend:\nunreachable", "unreachable\nother:\nunreachable",
                     "ret void ; unreachable", "unreachable, !other !1"):
            with self.subTest(body=body):
                self.assertEqual(definitions("define void @f() {\n" + body + "\n}"), {"f": False})

    def test_ambiguous_or_incomplete_definitions(self):
        header = "define void @f() {\n"
        definition = header + "unreachable\n}\n"
        for ir in (definition + definition, header + "unreachable", header + "}", "define void @() {\n}"):
            with self.subTest(ir=ir), self.assertRaises(ValueError):
                definitions(ir)


if __name__ == "__main__":
    unittest.main()
