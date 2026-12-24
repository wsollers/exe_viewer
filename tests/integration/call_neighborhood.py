"""Exercise the installed-style graph interfaces on one known ELF on either host."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class CallInterfaces(unittest.TestCase):
    def command(self, *options, keys="", success=True):
        result = subprocess.run([exe, image, "--focus", "main", *options], input=keys,
                                capture_output=True, encoding="utf-8", timeout=30, check=False)
        self.assertEqual(result.returncode == 0, success, result.stderr)
        return result.stdout

    def test_depth_and_evidence(self):
        one = json.loads(self.command("--depth", "1", "--json"))
        two = json.loads(self.command("--json"))
        self.assertEqual(one["center"], two["center"])
        self.assertFalse(two["truncated"] or two["incomplete_scan"])
        names = {node["address"]: node["name"] for node in two["nodes"]}
        self.assertEqual(names[two["center"]], "main")
        self.assertEqual({link["depth"] for link in one["links"]}, {1})
        paths = {(names[e["from"]], names[e["to"]]) for e in two["links"] if e["evidence"] == "direct"}
        self.assertTrue({("main", "first"), ("main", "second"), ("first", "leaf"),
                         ("second", "leaf")} <= paths)
        self.assertEqual(self.command("--depth", "0", success=False), "")

    def test_script_and_keyboard(self):
        graph = json.loads(self.command("--json"))
        with tempfile.TemporaryDirectory() as root:
            script = Path(root) / "calls.lua"
            script.write_text('print(graph.center .. "/" .. #graph.links)', encoding="utf-8")
            result = self.command("--lua", str(script))
            self.assertIn(f"{graph['center']}/{len(graph['links'])}", result)
        output = self.command("--tui", keys="s 1\n1\nd\nb\nq\n")
        self.assertIn(graph["links"][0]["site"] + "  call", output)
        self.assertIn("> first [", output)
        self.assertIn("> main [", output)


if __name__ == "__main__":
    _, exe, image = sys.argv
    unittest.main(argv=[sys.argv[0]])
