"""Tests for filter list conversion and domain source collection."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cloudflare_gateway import config
from cloudflare_gateway.converter import (
    convert_to_allow_list,
    convert_to_block_list,
    extract_domains,
)
from cloudflare_gateway.sources import AllowDomainConverter, BlockDomainConverter


class TestConverter(unittest.TestCase):
    def test_ignores_cosmetic_and_html_rules(self) -> None:
        content = (
            "youtube.com##.ytd-ad-slot\n"
            "google.com#@#.ad-banner\n"
            "example.org#$#hide-if-contains 'ad'\n"
            "example.net#%#//scriptlet('abort')\n"
            "site.test$$script[tag-content='ads']\n"
            "site2.test$@$script\n"
            "||real-ad.example^\n"
        )
        domains = convert_to_block_list(content)
        self.assertEqual(domains, ["real-ad.example"])

    def test_handles_adblock_modifiers_safely(self) -> None:
        content = (
            "||badfilter-site.com^$badfilter\n"
            "||rewrite-site.com^$dnsrewrite=1.2.3.4\n"
            "||dnstype-site.com^$dnstype=HTTPS\n"
            "||scoped-client.com^$client=192.168.1.1\n"
            "||scoped-app.com^$app=com.example\n"
            "||browser-only.com^$script\n"
            "||denyallow-site.com^$denyallow=sub.denyallow-site.com\n"
            "||valid-important.com^$important\n"
            "||valid-all.com^$all\n"
            "@@||except-important.com^$important\n"
            "@@||except-badfilter.com^$badfilter\n"
        )
        exceptions: set[str] = set()
        domains = convert_to_block_list(content, exception_domains=exceptions)
        self.assertEqual(domains, ["valid-all.com", "valid-important.com"])
        self.assertEqual(exceptions, {"except-important.com"})

    def test_handles_hosts_comments_multihost_ipv6_and_paths(self) -> None:
        content = (
            "# full line comment\n"
            "! adblock comment\n"
            "/regex-comment/\n"
            "0.0.0.0 inline.example.com # comment should keep domain\n"
            "127.0.0.1 first.example.org second.example.org # two on one line\n"
            "::1 ipv6host.example.net\n"
            "110.43.121.13 bigota.d.miui.com\n"
            "0.0.0.0 localhost\n"
            "127.0.0.1 192.168.1.50\n"
            "0.0.0.0 1.2.3.4.5\n"
            "||cdn.example.com/banner.js\n"
            "||cdn.example.com^/tracker.js\n"
            "||*.wildcard.example.org^\n"
            "trailing-dot.example.com.\n"
        )
        domains = convert_to_block_list(content)
        self.assertEqual(
            domains,
            [
                "first.example.org",
                "inline.example.com",
                "ipv6host.example.net",
                "second.example.org",
                "trailing-dot.example.com",
                "wildcard.example.org",
            ],
        )

    def test_removes_subdomains_for_block_but_not_allow(self) -> None:
        block_domains = convert_to_block_list("example.com\nads.example.com\n")
        self.assertEqual(block_domains, ["example.com"])

        allow_domains = convert_to_allow_list(
            "example.com\napi.example.com\n@@||cdn.example.com^\n"
        )
        self.assertEqual(
            allow_domains,
            ["api.example.com", "cdn.example.com", "example.com"],
        )

    def test_extracts_idna_domains(self) -> None:
        domains: set[str] = set()
        extract_domains("||bücher.example^", domains)
        self.assertEqual(domains, {"xn--bcher-kva.example"})


class TestSources(unittest.TestCase):
    def test_plaintext_fallback_skips_indented_comments_and_dedupes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plain = Path(tmp) / "plain.txt"
            plain.write_text(
                "  # commented url\nhttps://a.example/list.txt\n\nhttps://a.example/list.txt\n",
                encoding="utf-8",
            )
            conv = BlockDomainConverter()
            urls = conv.read_urls_from_file(plain)
            self.assertEqual(urls, ["https://a.example/list.txt", "https://a.example/list.txt"])

        with (
            mock.patch.dict(os.environ, {"ADLIST_URLS": "https://a.example/list.txt https://b.example/list.txt"}),
            tempfile.TemporaryDirectory() as tmp,
        ):
            ini = Path(tmp) / "adlist.ini"
            ini.write_text("[Ad]\nA = https://a.example/list.txt\n", encoding="utf-8")
            urls = BlockDomainConverter().read_urls("ADLIST_URLS", ini)
            self.assertEqual(urls, ["https://a.example/list.txt", "https://b.example/list.txt"])

    def test_sources_join_without_trailing_newlines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ad_ini = root / "adlist.ini"
            ad_ini.write_text("[Ad]\nA = https://one.test/a\nB = https://two.test/b\n", encoding="utf-8")
            dyn_black = root / "dyn_b.txt"
            dyn_black.write_text("dyn-black.example", encoding="utf-8")
            synced = root / "synced.txt"
            synced.write_text("synced-black.example", encoding="utf-8")

            w_ini = root / "whitelist.ini"
            w_ini.write_text("[White]\nW = https://one.test/w\n", encoding="utf-8")
            dyn_white = root / "dyn_w.txt"
            dyn_white.write_text("dyn-white.example", encoding="utf-8")

            responses = {
                "https://one.test/a": "one.example",  # no trailing newline!
                "https://two.test/b": "two.example\n@@||exc.example^",
                "https://one.test/w": "allow.example",  # no trailing newline!
            }

            with (
                mock.patch.multiple(
                    config,
                    ADLIST_FILE=ad_ini,
                    WHITELIST_FILE=w_ini,
                    DYNAMIC_BLACKLIST_FILE=dyn_black,
                    DYNAMIC_WHITELIST_FILE=dyn_white,
                    SYNCED_BLACKLIST_FILES=(synced,),
                ),
                mock.patch.dict(os.environ, {"DYNAMIC_BLACKLIST": "", "DYNAMIC_WHITELIST": ""}),
                mock.patch.object(
                    BlockDomainConverter,
                    "download_file",
                    side_effect=lambda url: responses[url],
                ),
                mock.patch.object(
                    AllowDomainConverter,
                    "download_file",
                    side_effect=lambda url: responses[url],
                ),
            ):
                blk = BlockDomainConverter()
                blocked = blk.process_urls()
                self.assertEqual(
                    blocked,
                    [
                        "dyn-black.example",
                        "one.example",
                        "synced-black.example",
                        "two.example",
                    ],
                )
                self.assertEqual(blk.auto_whitelist_domains, {"exc.example"})

                allowed = AllowDomainConverter().process_urls(
                    extra_domains=blk.auto_whitelist_domains
                )
                self.assertEqual(
                    allowed,
                    ["allow.example", "dyn-white.example", "exc.example"],
                )


if __name__ == "__main__":
    unittest.main()
