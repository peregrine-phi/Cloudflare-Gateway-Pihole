"""Tests for config loading, credential validation, and CLI entrypoints."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cloudflare_gateway import cli, config


class TestConfigAndCLI(unittest.TestCase):
    def test_load_dotenv_supports_export_quotes_and_placeholders(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_path = Path(tmp) / ".env"
            env_path.write_text(
                "# comment\n"
                'export CF_API_TOKEN="<your CF_API_TOKEN value>"\n'
                "CF_IDENTIFIER = 'acc-123'\n"
                "EMPTY=\n",
                encoding="utf-8",
            )
            parsed = config.load_dotenv(env_path)
            self.assertEqual(parsed["CF_API_TOKEN"], "your CF_API_TOKEN value")
            self.assertEqual(parsed["CF_IDENTIFIER"], "acc-123")
            self.assertEqual(parsed["EMPTY"], "")

    def test_require_credentials_rejects_placeholder_and_invalid_options(self) -> None:
        with mock.patch.multiple(
            config,
            CF_API_TOKEN="your CF_API_TOKEN value",
            CF_IDENTIFIER="acc-123",
        ), self.assertRaises(config.ConfigError):
            config.require_credentials()

        with mock.patch.multiple(
            config,
            CF_API_TOKEN="real-token",
            CF_IDENTIFIER="real-id",
            ALLOW_MATCH_MODE="invalid",
        ), self.assertRaises(config.ConfigError):
            config.require_credentials()

        with mock.patch.multiple(
            config,
            CF_API_TOKEN="real-token",
            CF_IDENTIFIER="real-id",
            ALLOW_MATCH_MODE="fqdn",
            MAX_GATEWAY_DOMAINS=100,
            MAX_GATEWAY_LISTS=10,
            GATEWAY_LIST_CAPACITY=1000,
        ):
            config.require_credentials()

    def test_cli_help_without_credentials(self) -> None:
        env = {k: v for k, v in os.environ.items() if k not in ("CF_API_TOKEN", "CF_IDENTIFIER")}
        for module_name in ("cloudflare_gateway", "src"):
            proc = subprocess.run(
                [sys.executable, "-m", module_name, "--help"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertIn("run", proc.stdout)
            self.assertIn("leave", proc.stdout)

    def test_cli_missing_credentials_exits_nonzero(self) -> None:
        with mock.patch.multiple(config, CF_API_TOKEN=None, CF_IDENTIFIER=None):
            with self.assertRaises(SystemExit) as ctx:
                cli.main(["run"])
            self.assertEqual(ctx.exception.code, 1)


if __name__ == "__main__":
    unittest.main()
