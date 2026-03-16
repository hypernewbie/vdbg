import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import vdbg


class VdbgLiveTests(unittest.TestCase):
    def test_live_symbol_server_opt_in(self):
        if os.environ.get("VDBG_RUN_LIVE_TESTS") != "1":
            self.skipTest("Set VDBG_RUN_LIVE_TESTS=1 to enable live Microsoft symbol server checks.")

        symbol_path = vdbg.build_symbol_path(
            Path(os.environ.get("VDBG_LIVE_SYMBOL_CACHE", Path.cwd() / "vdbg_temp" / "symbols")),
            [Path.cwd()],
            use_symbol_server=True,
        )
        self.assertIn(vdbg.DEFAULT_SYMBOL_SERVER, symbol_path)


if __name__ == "__main__":
    unittest.main()
