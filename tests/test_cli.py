from __future__ import annotations

import unittest

from main import build_parser


class CliTests(unittest.TestCase):
    def test_default_call_depth_is_seven(self) -> None:
        args = build_parser().parse_args(["app.apk"])

        self.assertEqual(args.max_call_depth, 7)

    def test_data_flow_enabled_by_default(self) -> None:
        args = build_parser().parse_args(["app.apk"])

        self.assertFalse(args.sem_fluxo_dados)

    def test_sem_fluxo_dados_flag(self) -> None:
        args = build_parser().parse_args(["app.apk", "--sem-fluxo-dados"])

        self.assertTrue(args.sem_fluxo_dados)
        self.assertEqual(args.max_call_depth, 7)


if __name__ == "__main__":
    unittest.main()
