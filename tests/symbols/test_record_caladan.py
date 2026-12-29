from contextlib import chdir
import json
import os
from pathlib import Path
import runpy
import shlex
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch


layouts = Path(__file__).resolve().parents[2] / "deps/libs/layouts"
record = runpy.run_path(str(layouts / "record-caladan.py"))["record"]


class RecordCaladan(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.lib = root / "caladan/lib"
        self.joined = root / "socket-mux-caladan/lib"
        self.top = root / "build"
        for directory in (self.lib, self.joined, self.top):
            directory.mkdir(parents=True)
        for name in ("libruntime.a", "libnet.a", "libbase.a"):
            archive = self.lib / name
            archive.write_text(name)
            archive.chmod(0o444)
            (self.joined / name).symlink_to(archive)
        self.enterContext(chdir(self.top))
        self.enterContext(patch.dict(os.environ, NIX_BUILD_TOP=str(self.top)))

    def capture(self, *args):
        # Supply an empty linker map and let layouts.py retain the actual input files.
        def link(command, env):
            Path(command[-1].removeprefix("-Map=")).touch()
            return subprocess.CompletedProcess(command, 0)

        with patch("subprocess.run", link):
            record(str(layouts / "layouts.py"), str(self.lib), "ld", *args)
        link_file, = Path("layout-links").glob("*/link.json")
        return json.loads(link_file.read_text())["args"], link_file.parent / "tree" / self.top.relative_to("/")

    def test_one_writable_copy_per_archive_across_aliases(self):
        Path("alias").symlink_to(self.joined / "libruntime.a")
        Path("libnet.a").write_text("unrelated")
        Path("-lruntime").symlink_to(self.lib / "libruntime.a")
        Path("inputs").write_text(shlex.join([str(self.lib / "libruntime.a"), "alias", "../caladan/lib/libnet.a",
                                             str(self.joined / "libbase.a"), "./libnet.a", "-lruntime"]))
        output = str(self.top / "app")
        with patch("shutil.copyfile", wraps=shutil.copyfile) as copy:
            args, kept = self.capture("-o", output, "@inputs")
        self.assertEqual(copy.call_count, 3)
        self.assertEqual(args, ["-o", output, "app.caladan-lto/libruntime.a", "app.caladan-lto/libruntime.a",
                                "app.caladan-lto/libnet.a", "app.caladan-lto/libbase.a", "./libnet.a", "-lruntime"])
        for name in ("libruntime.a", "libnet.a", "libbase.a"):
            staged = kept / "app.caladan-lto" / name
            self.assertEqual(staged.read_text(), name)
            self.assertTrue(staged.stat().st_mode & 0o200)
            self.assertFalse(staged.samefile(self.lib / name))
        self.assertFalse(Path("app.caladan-lto").exists())

    def test_output_and_unrelated_inputs_pass_through(self):
        Path("output").symlink_to(self.lib / "libbase.a")
        Path("libruntime.a").write_text("unrelated")
        original = ["-o", "output", "./libruntime.a", f"-L{self.joined}", "-lnet", f"--trace-symbol={self.lib}/libnet.a"]
        with patch("shutil.copyfile") as copy:
            args, _ = self.capture(*original)
        self.assertEqual(args, original)
        copy.assert_not_called()

    def test_joined_archive_cleaned_up_on_failure(self):
        with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 1)) as link, self.assertRaises(SystemExit):
            record(str(layouts / "layouts.py"), str(self.lib), "ld", str(self.joined / "libnet.a"), "-o", "app")
        self.assertEqual(link.call_args.args[0][1], "app.caladan-lto/libnet.a")
        self.assertFalse(Path("app.caladan-lto").exists())


if __name__ == "__main__":
    unittest.main()
