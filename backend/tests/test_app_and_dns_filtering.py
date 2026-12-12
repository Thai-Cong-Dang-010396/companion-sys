from __future__ import annotations

import asyncio
import hashlib
import shutil
import socket
import struct
import sys
import tempfile
import types
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

# Allow running pure-stdlib tests even in minimal containers without third-party psutil
if "psutil" not in sys.modules:
    _stub_psutil = types.ModuleType("psutil")
    _stub_psutil.process_iter = lambda *_args, **_kwargs: []  # type: ignore[attr-defined]
    sys.modules["psutil"] = _stub_psutil

from ogk_agent.dns_proxy import (  # noqa: E402
    DNS_TYPE_A,
    DNS_TYPE_AAAA,
    DNS_TYPE_CNAME,
    DnsPolicyConfig,
    LocalDnsProxyServer,
    RCODE_NOERROR,
    RCODE_NXDOMAIN,
    build_dns_query_packet,
    build_dns_response,
    parse_dns_query,
    parse_dns_response_summary,
    validate_loopback_dns_host,
)
from ogk_agent.system_enforcer import (  # noqa: E402
    SystemDnsAndDohEnforcer,
    build_windows_apply_dns_script,
    build_windows_clear_doh_script,
    build_windows_disable_doh_script,
    build_windows_restore_dns_commands,
    sanitize_dns_servers,
)
from ogk_shared.binary_hash import (  # noqa: E402
    compute_file_sha256,
    is_os_or_system_application,
    is_protected_process,
    match_executable_against_rules,
    normalize_sha256_list,
)
from ogk_shared.domain_catalog import (  # noqa: E402
    AGE_TIER_WEB_DEFAULTS,
    DOMAIN_CLASSIFICATION_TABLE,
    SUGGESTED_BENCHMARK_GROUPS,
    SUGGESTED_DOH_5_DOMAINS,
    SUGGESTED_EDU_20_DOMAINS,
    SUGGESTED_ENTERTAINMENT_10_DOMAINS,
    SUGGESTED_GAMES_7_DOMAINS,
    SUGGESTED_SIMULATED_BLOCK_10_DOMAINS,
    SUGGESTED_SOCIAL_8_DOMAINS,
    TEST_20_EDU_DOMAINS,
    TEST_50_BLOCK_DOMAINS,
    WEB_CATEGORIES_6,
    classify_domain,
    extract_domain_override_maps,
    match_doh_endpoint,
    match_safesearch,
    resolve_domain_catalog_entries,
)


class _FakeProcess:
    def __init__(
        self,
        pid: int,
        name: str,
        exe: str | None,
        cmdline: list[str] | None = None,
    ) -> None:
        self.info = {"pid": pid, "name": name, "exe": exe, "cmdline": cmdline or []}
        self.terminated = False
        self.killed = False

    def terminate(self) -> None:
        self.terminated = True

    def wait(self, timeout: float = 0.0) -> None:
        return None

    def is_running(self) -> bool:
        return False

    def kill(self) -> None:
        self.killed = True


class TestSha256AppControlAndDialog(unittest.TestCase):
    def test_renamed_executable_detected_via_sha256_and_never_silent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            notepad_path = Path(tmp) / "notepad.exe"
            renamed_path = Path(tmp) / "game.exe"
            binary_bytes = b"MZ-OGK-DEMO-NOTEPAD-BINARY-CONTENT-2026" * 64
            notepad_path.write_bytes(binary_bytes)
            shutil.copyfile(notepad_path, renamed_path)

            expected_sha = hashlib.sha256(binary_bytes).hexdigest().lower()
            self.assertEqual(compute_file_sha256(notepad_path), expected_sha)
            self.assertEqual(compute_file_sha256(renamed_path), expected_sha)

            rules = [
                {
                    "id": "app-notepad",
                    "name": "Notepad / Ghi chú",
                    "category": "Học tập",
                    "enabled": False,
                    "executableNames": ["notepad.exe"],
                    "sha256Hashes": [expected_sha],
                    "blockReason": "Bố mẹ tạm khóa Notepad trong khung giờ kiểm tra bài tập.",
                    "blockDurationLabel": "Đến 21:00 tối nay",
                }
            ]

            # Process has been renamed from notepad.exe -> game.exe, yet binary SHA-256 matches!
            match = match_executable_against_rules(
                process_name="game.exe",
                executable_path=str(renamed_path),
                sha256_hex=compute_file_sha256(renamed_path),
                app_rules=rules,
            )
            self.assertIsNotNone(match)
            assert match is not None
            self.assertEqual(match.rule_id, "app-notepad")
            self.assertEqual(match.rule_name, "Notepad / Ghi chú")
            self.assertEqual(match.matched_by, "sha256")
            self.assertEqual(match.matched_sha256, expected_sha)
            self.assertEqual(match.process_name, "game.exe")
            self.assertIn("tạm khóa Notepad", match.reason)
            self.assertEqual(match.duration_label, "Đến 21:00 tối nay")

    def test_protected_system_processes_never_blocked(self) -> None:
        self.assertTrue(is_protected_process("explorer.exe"))
        self.assertTrue(is_protected_process("EmergencyDialer.exe"))
        match = match_executable_against_rules(
            process_name="explorer.exe",
            executable_path="C:\\Windows\\explorer.exe",
            sha256_hex="a" * 64,
            app_rules=[
                {
                    "id": "evil-rule",
                    "name": "Explorer",
                    "category": "Giải trí",
                    "enabled": False,
                    "executableNames": ["explorer.exe"],
                    "sha256Hashes": ["a" * 64],
                }
            ],
        )
        self.assertIsNone(match)

    def test_normalize_sha256_list_filters_invalid_entries(self) -> None:
        valid = "A" * 64
        cleaned = normalize_sha256_list([valid, "not-a-hash", f"  {valid.lower()}  ", "1234"])
        self.assertEqual(cleaned, ["a" * 64])

    def test_cross_platform_bare_process_name_matches_exe_rule(self) -> None:
        match = match_executable_against_rules(
            process_name="discord",
            executable_path="/usr/bin/discord",
            sha256_hex=None,
            app_rules=[
                {
                    "id": "app-discord",
                    "name": "Discord",
                    "category": "Mạng xã hội",
                    "enabled": False,
                    "executableNames": ["discord.exe"],
                    "sha256Hashes": [],
                    "blockReason": "Tạm khóa Discord trong giờ học.",
                    "blockDurationLabel": "Đến 21:00",
                }
            ],
        )
        self.assertIsNotNone(match)
        assert match is not None
        self.assertEqual(match.rule_id, "app-discord")
        self.assertEqual(match.matched_by, "process_name")
        self.assertEqual(match.process_name, "discord")

    def test_os_and_system_applications_are_excluded_from_discovery(self) -> None:
        # Built-in OS tools (other than Notepad), drivers, runtimes & system paths must be ignored
        os_cases = [
            ("calc.exe", r"C:\Windows\System32\calc.exe", "Calculator", "Microsoft", ""),
            ("mspaint.exe", r"C:\Windows\System32\mspaint.exe", "Paint", "Microsoft", ""),
            ("regedit.exe", r"C:\Windows\regedit.exe", "Registry Editor", "Microsoft", ""),
            ("msedgewebview2.exe", r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\msedgewebview2.exe", "Microsoft Edge WebView2 Runtime", "Microsoft Corporation", ""),
            ("vc_redist.x64.exe", r"C:\Temp\vc_redist.x64.exe", "Microsoft Visual C++ 2015-2022 Redistributable", "Microsoft Corporation", ""),
            ("gnome-control-center", "/usr/bin/gnome-control-center", "Settings", "", "GNOME;GTK;Settings;System;"),
            ("Terminal", "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", "Terminal", "Apple", ""),
        ]
        for exe, path, name, pub, cats in os_cases:
            self.assertTrue(
                is_os_or_system_application(
                    exe_name=exe,
                    exe_path=path,
                    display_name=name,
                    publisher=pub,
                    desktop_categories=cats,
                ),
                f"Expected OS app to be excluded: {exe} ({path})",
            )

        # Real user-installed applications across all 4 categories + Notepad must be kept
        user_cases = [
            ("notepad.exe", r"C:\Windows\System32\notepad.exe", "Notepad / Ghi chú", "Microsoft Windows", ""),
            ("Notepad.exe", r"C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2405.13.0_x64__8wekyb3d8bbwe\Notepad\Notepad.exe", "Windows Notepad", "Microsoft Corporation", ""),
            ("chrome.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe", "Google Chrome", "Google LLC", ""),
            ("msedge.exe", r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", "Microsoft Edge", "Microsoft Corporation", ""),
            ("Code.exe", r"C:\Users\An\AppData\Local\Programs\Microsoft VS Code\Code.exe", "Visual Studio Code", "Microsoft Corporation", ""),
            ("GeoGebra.exe", r"C:\Program Files\GeoGebra\GeoGebra.exe", "GeoGebra Classic", "GeoGebra", ""),
            ("Zalo.exe", r"C:\Users\An\AppData\Local\Programs\Zalo\Zalo.exe", "Zalo", "VNG", ""),
            ("RobloxPlayerBeta.exe", r"C:\Users\An\AppData\Local\Roblox\Versions\RobloxPlayerBeta.exe", "Roblox Player", "Roblox", ""),
            ("anki", "/usr/bin/anki", "Anki Flashcards", "", "Education;"),
        ]
        for exe, path, name, pub, cats in user_cases:
            self.assertFalse(
                is_os_or_system_application(
                    exe_name=exe,
                    exe_path=path,
                    display_name=name,
                    publisher=pub,
                    desktop_categories=cats,
                ),
                f"Expected user app to be discovered: {exe} ({path})",
            )

    def test_system_dns_enforcer_reports_status_safely(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            enforcer = SystemDnsAndDohEnforcer(Path(tmp))
            status = enforcer.get_status()
            self.assertIn("isElevated", status)
            self.assertIn("systemDnsEnforced", status)
            self.assertFalse(status["systemDnsEnforced"])
            # Calling apply with non-53 port or non-root returns structured diagnostic without crashing
            applied = enforcer.apply(dns_port=5353, dns_proxy_running=True)
            self.assertFalse(applied["systemDnsEnforced"])
            self.assertTrue(bool(applied.get("lastError")))

    def test_process_monitor_terminates_and_emits_explanation_if_schemas_available(self) -> None:
        try:
            from ogk_agent.process_monitor import scan_and_enforce_processes
            from ogk_shared.schemas import AppRuleSchema, PolicyBundleSchema
        except ImportError:
            self.skipTest("pydantic not installed in pure-stdlib container")

        with tempfile.TemporaryDirectory() as tmp:
            renamed_path = Path(tmp) / "game.exe"
            payload = b"MZ-NOTEPAD-EXECUTABLE-SAMPLE-V2" * 32
            renamed_path.write_bytes(payload)
            sha = compute_file_sha256(renamed_path)
            assert sha is not None

            fake_proc = _FakeProcess(pid=4242, name="game.exe", exe=str(renamed_path))
            policy = PolicyBundleSchema(
                deviceId="dev-test",
                childName="Minh Anh",
                policyVersion=1,
                profileTier="9-11",
                profileLabel="9–11 tuổi",
                dailyLimitMinutes=90,
                apps=[
                    AppRuleSchema(
                        id="app-notepad",
                        name="Notepad",
                        category="Học tập",
                        scheduleText="Cả ngày",
                        enabled=False,
                        executableNames=["notepad.exe"],
                        sha256Hashes=[sha],
                        blockReason="Tạm khóa Notepad để kiểm thử SHA-256.",
                        blockDurationLabel="30 phút",
                    )
                ],
                webCategories=[],
            )
            report = scan_and_enforce_processes(
                policy,
                enforce_strict=True,
                allow_kill=True,
                process_iter_fn=lambda _attrs: [fake_proc],
            )
            self.assertTrue(fake_proc.terminated)
            self.assertEqual(report.terminated_pids, [4242])
            self.assertEqual(len(report.matched_events), 1)
            evt = report.matched_events[0]
            self.assertEqual(evt["appName"], "Notepad")
            self.assertEqual(evt["processName"], "game.exe")
            self.assertEqual(evt["matchedBy"], "sha256")
            self.assertEqual(evt["matchedSha256"], sha)
            self.assertIn("SHA-256", evt["reason"])


class TestDomainCatalogAndSafety(unittest.TestCase):
    def test_catalog_has_6_categories_and_at_least_200_safe_entries(self) -> None:
        self.assertEqual(len(WEB_CATEGORIES_6), 6)
        category_ids = {c.id for c in WEB_CATEGORIES_6}
        self.assertEqual(
            category_ids,
            {"education", "entertainment", "social", "games", "inappropriate", "uncategorized"},
        )
        self.assertGreaterEqual(len(DOMAIN_CLASSIFICATION_TABLE), 200)
        self.assertEqual(len(TEST_50_BLOCK_DOMAINS), 50)
        self.assertEqual(len(TEST_20_EDU_DOMAINS), 20)

        # Ensure every single category has entries and default policies for 6-11
        counts = {cid: 0 for cid in category_ids}
        for row in DOMAIN_CLASSIFICATION_TABLE:
            counts[row["categoryId"]] += 1
        for cid, cnt in counts.items():
            self.assertGreaterEqual(cnt, 25, f"Category {cid} too small")

        for tier in ("6-8", "9-11"):
            self.assertEqual(AGE_TIER_WEB_DEFAULTS[tier]["education"], "allow")
            self.assertEqual(AGE_TIER_WEB_DEFAULTS[tier]["social"], "block")
            self.assertEqual(AGE_TIER_WEB_DEFAULTS[tier]["games"], "block")
            self.assertEqual(AGE_TIER_WEB_DEFAULTS[tier]["inappropriate"], "block")
            self.assertEqual(AGE_TIER_WEB_DEFAULTS[tier]["uncategorized"], "block")

    def test_strict_data_safety_no_adult_domains_in_catalog_or_tests(self) -> None:
        forbidden_tokens = ("porn", "xxx", "xvideos", "xnxx", "pornhub", "sex", "hentai", "nsfw")
        all_domains = (
            [row["domain"] for row in DOMAIN_CLASSIFICATION_TABLE]
            + list(TEST_50_BLOCK_DOMAINS)
            + list(TEST_20_EDU_DOMAINS)
            + list(SUGGESTED_EDU_20_DOMAINS)
            + list(SUGGESTED_ENTERTAINMENT_10_DOMAINS)
            + list(SUGGESTED_SOCIAL_8_DOMAINS)
            + list(SUGGESTED_GAMES_7_DOMAINS)
            + list(SUGGESTED_DOH_5_DOMAINS)
            + list(SUGGESTED_SIMULATED_BLOCK_10_DOMAINS)
        )
        for domain in all_domains:
            lower = domain.lower()
            for tok in forbidden_tokens:
                self.assertNotIn(tok, lower, f"Disallowed adult token '{tok}' found in {domain}")

    def test_benchmark_50_block_and_20_edu_zero_false_positives(self) -> None:
        for tier in ("6-8", "9-11"):
            proxy = LocalDnsProxyServer(
                policy_provider=lambda t=tier: DnsPolicyConfig(age_tier=t, safe_search_enabled=True)
            )
            bench = proxy.run_benchmark()
            self.assertGreaterEqual(bench["blockRatePercent"], 95.0)
            self.assertTrue(bench["passedBlockThreshold95"])
            self.assertEqual(bench["eduFalsePositives"], 0)
            self.assertTrue(bench["passedZeroFalsePositives"])
            for ss in bench["safesearchChecks"]:
                if ss["domain"] == "www.youtube.com" and tier == "6-8":
                    self.assertEqual(ss["action"], "block")
                else:
                    self.assertEqual(ss["action"], "safesearch")
                    self.assertTrue(ss["safeSearchApplied"])

    def test_suggested_60_domain_dataset_and_game_budget_lock(self) -> None:
        self.assertEqual(len(SUGGESTED_BENCHMARK_GROUPS), 6)
        self.assertEqual(len(SUGGESTED_EDU_20_DOMAINS), 20)
        self.assertEqual(len(SUGGESTED_ENTERTAINMENT_10_DOMAINS), 10)
        self.assertEqual(len(SUGGESTED_SOCIAL_8_DOMAINS), 8)
        self.assertEqual(len(SUGGESTED_GAMES_7_DOMAINS), 7)
        self.assertEqual(len(SUGGESTED_DOH_5_DOMAINS), 5)
        self.assertEqual(len(SUGGESTED_SIMULATED_BLOCK_10_DOMAINS), 10)

        # Default 9-11 policy: edu allowed (0/20 blocked), kids entertainment open, social/games/doh/sim blocked
        proxy_9_11 = LocalDnsProxyServer(
            policy_provider=lambda: DnsPolicyConfig(age_tier="9-11", safe_search_enabled=True, block_doh=True)
        )
        bench_9_11 = proxy_9_11.run_benchmark()
        suggested = bench_9_11["suggestedDataset"]
        self.assertEqual(suggested["totalDomains"], 60)
        self.assertTrue(suggested["overallPassed"])

        groups_by_id = {g["id"]: g for g in suggested["groups"]}
        self.assertEqual(groups_by_id["education"]["allowedCount"], 20)
        self.assertEqual(groups_by_id["education"]["blockedCount"], 0)
        self.assertEqual(groups_by_id["entertainment_safe"]["allowedCount"], 10)
        self.assertEqual(groups_by_id["social"]["blockedCount"], 8)
        self.assertEqual(groups_by_id["games"]["blockedCount"], 7)
        self.assertEqual(groups_by_id["doh"]["blockedCount"], 5)
        self.assertEqual(groups_by_id["simulated_block"]["blockedCount"], 10)

        # 12-14 tier with games='limit': games allowed while budget remains, then all 7 blocked once game_budget_locked=True
        proxy_12_open = LocalDnsProxyServer(
            policy_provider=lambda: DnsPolicyConfig(
                age_tier="12-14", safe_search_enabled=True, block_doh=True, game_budget_locked=False
            )
        )
        g_open = {g["id"]: g for g in proxy_12_open.run_benchmark()["suggestedDataset"]["groups"]}["games"]
        self.assertEqual(g_open["allowedCount"], 7)
        self.assertEqual(g_open["blockedCount"], 0)

        proxy_12_locked = LocalDnsProxyServer(
            policy_provider=lambda: DnsPolicyConfig(
                age_tier="12-14", safe_search_enabled=True, block_doh=True, game_budget_locked=True
            )
        )
        g_locked = {g["id"]: g for g in proxy_12_locked.run_benchmark()["suggestedDataset"]["groups"]}["games"]
        self.assertEqual(g_locked["blockedCount"], 7)
        self.assertTrue(g_locked["passed"])

        # Direct DoH helper check
        self.assertIsNotNone(match_doh_endpoint("cloudflare-dns.com"))
        self.assertIsNotNone(match_doh_endpoint("use-application-dns.net"))

    def test_subdomain_inheritance_and_protected_edu_override(self) -> None:
        ev_sub = classify_domain("play.roblox.com", age_tier="9-11")
        self.assertTrue(ev_sub["blocked"])
        self.assertTrue(ev_sub["subdomainInherited"])
        self.assertEqual(ev_sub["matchedRuleDomain"], "roblox.com")

        ev_custom_sub = classify_domain(
            "vip.casino-promo.example.com",
            custom_blocked_domains={"casino-promo.example.com"},
            age_tier="12-14",
        )
        self.assertTrue(ev_custom_sub["blocked"])
        self.assertTrue(ev_custom_sub["subdomainInherited"])
        self.assertEqual(ev_custom_sub["matchedRuleDomain"], "casino-promo.example.com")

        ev_edu = classify_domain(
            "portal.hust.edu.vn",
            custom_blocked_domains={"hust.edu.vn"},
            age_tier="6-8",
        )
        self.assertFalse(ev_edu["blocked"])
        self.assertTrue(ev_edu["protectedException"])

    def test_domain_catalog_crud_overrides_and_top_category_toggles(self) -> None:
        overrides = [
            {"domain": "mynewgame.example.net", "categoryId": "games", "note": "Game mới thêm"},
            {"domain": "youtube.com", "categoryId": "social", "note": "Chuyển sang MXH"},
            {"domain": "vnexpress.net", "categoryId": "entertainment", "deleted": True},
        ]
        entries = resolve_domain_catalog_entries(overrides)
        self.assertEqual(entries[0]["domain"], "mynewgame.example.net")
        self.assertEqual(entries[0]["source"], "custom")
        by_dom = {row["domain"]: row for row in entries}
        self.assertEqual(by_dom["youtube.com"]["categoryId"], "social")
        self.assertEqual(by_dom["youtube.com"]["source"], "edited")
        self.assertNotIn("vnexpress.net", by_dom)

        cat_overrides, excluded = extract_domain_override_maps(overrides)

        # Custom domain + subdomain inherit top-level category block/allow toggle
        ev_blk = classify_domain(
            "cdn.mynewgame.example.net",
            category_policies={"games": "block"},
            age_tier="9-11",
            domain_category_overrides=cat_overrides,
            excluded_catalog_domains=excluded,
        )
        self.assertTrue(ev_blk["blocked"])
        self.assertEqual(ev_blk["categoryId"], "games")
        self.assertTrue(ev_blk["subdomainInherited"])

        ev_allow = classify_domain(
            "cdn.mynewgame.example.net",
            category_policies={"games": "allow"},
            age_tier="9-11",
            domain_category_overrides=cat_overrides,
            excluded_catalog_domains=excluded,
        )
        self.assertFalse(ev_allow["blocked"])
        self.assertEqual(ev_allow["categoryId"], "games")

        # Reassigned built-in domain follows new category policy
        ev_reassigned = classify_domain(
            "m.youtube.com",
            category_policies={"social": "block", "entertainment": "allow"},
            age_tier="9-11",
            domain_category_overrides=cat_overrides,
            excluded_catalog_domains=excluded,
        )
        self.assertTrue(ev_reassigned["blocked"])
        self.assertEqual(ev_reassigned["categoryId"], "social")

        # Deleted built-in domain falls back to uncategorized
        ev_deleted = classify_domain(
            "vnexpress.net",
            category_policies={"entertainment": "allow", "uncategorized": "block"},
            age_tier="9-11",
            domain_category_overrides=cat_overrides,
            excluded_catalog_domains=excluded,
        )
        self.assertTrue(ev_deleted["blocked"])
        self.assertEqual(ev_deleted["categoryId"], "uncategorized")

    def test_benchmark_accepts_custom_6_group_and_50_20_datasets(self) -> None:
        overrides = [
            {"domain": "custom-social.example.org", "categoryId": "social"},
            {"domain": "custom-study.example.org", "categoryId": "education"},
        ]
        cat_overrides, excluded = extract_domain_override_maps(overrides)
        proxy = LocalDnsProxyServer(
            policy_provider=lambda: DnsPolicyConfig(
                age_tier="9-11",
                safe_search_enabled=True,
                block_doh=True,
                category_policies={
                    "education": "allow",
                    "entertainment": "allow",
                    "social": "block",
                    "games": "block",
                    "inappropriate": "block",
                    "uncategorized": "block",
                },
                domain_category_overrides=cat_overrides,
                excluded_catalog_domains=excluded,
            )
        )
        custom_dataset = {
            "suggestedGroups": {
                "education": ["custom-study.example.org", "khanacademy.org"],
                "entertainment_safe": ["cartoonnetwork.com"],
                "social": ["custom-social.example.org"],
                "games": ["roblox.com"],
                "doh": ["dns.google"],
                "simulated_block": ["casino-promo.example.com"],
            },
            "block50Domains": ["custom-social.example.org", "roblox.com", "casino-promo.example.com"],
            "edu20Domains": ["custom-study.example.org", "khanacademy.org"],
        }
        bench = proxy.run_benchmark(custom_dataset=custom_dataset)
        self.assertEqual(bench["totalBlockTestDomains"], 3)
        self.assertEqual(bench["blockedCount"], 3)
        self.assertEqual(bench["totalEduTestDomains"], 2)
        self.assertEqual(bench["eduFalsePositives"], 0)
        self.assertTrue(bench["passedBlockThreshold95"])
        self.assertTrue(bench["passedZeroFalsePositives"])
        suggested = bench["suggestedDataset"]
        self.assertEqual(suggested["totalDomains"], 7)
        self.assertTrue(suggested["overallPassed"])
        groups_by_id = {g["id"]: g for g in suggested["groups"]}
        self.assertEqual(groups_by_id["education"]["allowedCount"], 2)
        self.assertEqual(groups_by_id["social"]["blockedCount"], 1)


class TestLocalDnsProxyWireProtocol(unittest.IsolatedAsyncioTestCase):
    async def test_loopback_validation_rejects_public_interfaces(self) -> None:
        self.assertEqual(validate_loopback_dns_host("127.0.0.1"), "127.0.0.1")
        self.assertEqual(validate_loopback_dns_host("localhost"), "127.0.0.1")
        with self.assertRaises(ValueError):
            validate_loopback_dns_host("0.0.0.0")
        with self.assertRaises(ValueError):
            validate_loopback_dns_host("192.168.1.10")

    async def test_udp_and_tcp_dns_proxy_blocking_edu_and_safesearch(self) -> None:
        async def _fake_upstream(raw_packet: bytes, qname: str, qtype: int) -> bytes:
            question = parse_dns_query(raw_packet)
            assert question is not None
            ip_bytes = socket.inet_pton(socket.AF_INET, "93.184.216.34")
            from ogk_agent.dns_proxy import _build_rr

            rr = _build_rr(qname, DNS_TYPE_A, ip_bytes, ttl=120)
            return build_dns_response(raw_packet, question, rcode=RCODE_NOERROR, answers=[rr])

        proxy = LocalDnsProxyServer(
            host="127.0.0.1",
            port=0,  # OS assigns free loopback port for test without requiring root/port 53
            policy_provider=lambda: DnsPolicyConfig(age_tier="9-11", safe_search_enabled=True),
            upstream_resolver=_fake_upstream,
        )
        await proxy.start()
        self.assertTrue(proxy.running)
        self.assertIsNotNone(proxy.bound_port)
        port = int(proxy.bound_port or 0)

        try:
            # Helper to send raw UDP DNS query
            async def _udp_query(domain: str, qtype: int = DNS_TYPE_A) -> dict:
                pkt = build_dns_query_packet(domain, qtype=qtype, tx_id=0x4242)
                loop = asyncio.get_running_loop()

                def _exchange() -> bytes:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    sock.settimeout(2.0)
                    try:
                        sock.sendto(pkt, ("127.0.0.1", port))
                        data, _ = sock.recvfrom(4096)
                        return data
                    finally:
                        sock.close()

                raw_resp = await loop.run_in_executor(None, _exchange)
                return parse_dns_response_summary(raw_resp)

            # Helper to send raw TCP DNS query (2-byte big-endian prefix per RFC 1035)
            async def _tcp_query(domain: str, qtype: int = DNS_TYPE_A) -> dict:
                pkt = build_dns_query_packet(domain, qtype=qtype, tx_id=0x5151)
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                try:
                    writer.write(struct.pack("!H", len(pkt)) + pkt)
                    await writer.drain()
                    len_bytes = await reader.readexactly(2)
                    (msg_len,) = struct.unpack("!H", len_bytes)
                    resp = await reader.readexactly(msg_len)
                    return parse_dns_response_summary(resp)
                finally:
                    writer.close()
                    await writer.wait_closed()

            # 1. Blocked root + subdomain via UDP & TCP -> NXDOMAIN
            res_root = await _udp_query("roblox.com")
            self.assertEqual(res_root["rcode"], RCODE_NXDOMAIN)
            res_sub = await _tcp_query("play.roblox.com")
            self.assertEqual(res_sub["rcode"], RCODE_NXDOMAIN)

            res_unlisted = await _udp_query("sub.new-site-01.example.com")
            self.assertEqual(res_unlisted["rcode"], RCODE_NXDOMAIN)

            # 2. Educational domain -> NOERROR with upstream A record
            res_edu = await _udp_query("hust.edu.vn")
            self.assertEqual(res_edu["rcode"], RCODE_NOERROR)
            self.assertEqual(res_edu["answers"][0]["value"], "93.184.216.34")

            # 3. SafeSearch enforcement -> CNAME + A records matching official SafeSearch VIPs
            for host, expected_cname, expected_ip in (
                ("www.google.com", "forcesafesearch.google.com", "216.239.38.120"),
                ("www.bing.com", "strict.bing.com", "204.79.197.220"),
                ("duckduckgo.com", "safe.duckduckgo.com", "52.149.246.39"),
                ("www.youtube.com", "restrictmoderate.youtube.com", "216.239.38.120"),
            ):
                ss_resp = await _udp_query(host, DNS_TYPE_A)
                self.assertEqual(ss_resp["rcode"], RCODE_NOERROR)
                types_seen = [ans["type"] for ans in ss_resp["answers"]]
                values_seen = [ans["value"] for ans in ss_resp["answers"]]
                self.assertIn("CNAME", types_seen)
                self.assertIn("A", types_seen)
                self.assertIn(expected_cname, values_seen)
                self.assertIn(expected_ip, values_seen)

                # CNAME query check (nslookup -type=CNAME)
                ss_cname = await _tcp_query(host, DNS_TYPE_CNAME)
                self.assertEqual(ss_cname["rcode"], RCODE_NOERROR)
                self.assertEqual(ss_cname["answers"][0]["type"], "CNAME")
                self.assertEqual(ss_cname["answers"][0]["value"], expected_cname)

                # AAAA query check -> returns CNAME only (prevents IPv6 SafeSearch bypass)
                ss_aaaa = await _udp_query(host, DNS_TYPE_AAAA)
                self.assertEqual(ss_aaaa["rcode"], RCODE_NOERROR)
                self.assertEqual(ss_aaaa["answers"][0]["type"], "CNAME")
                self.assertEqual(ss_aaaa["answers"][0]["value"], expected_cname)

            # 4. DoH endpoint & canary bypass blocking via UDP & TCP -> NXDOMAIN
            for doh_host in ("cloudflare-dns.com", "dns.google", "use-application-dns.net"):
                res_doh_udp = await _udp_query(doh_host)
                self.assertEqual(res_doh_udp["rcode"], RCODE_NXDOMAIN)
                res_doh_tcp = await _tcp_query(doh_host)
                self.assertEqual(res_doh_tcp["rcode"], RCODE_NXDOMAIN)

            stats = proxy.get_stats()
            self.assertGreater(stats["blockedQueries"], 0)
            self.assertGreater(stats["safesearchRewrites"], 0)
            self.assertGreater(stats["allowedQueries"], 0)
            self.assertGreaterEqual(stats["dohBlockedQueries"], 6)
        finally:
            await proxy.stop()
            self.assertFalse(proxy.running)

    async def test_localhost_resolves_locally_even_when_locked_or_upstream_offline(self) -> None:
        async def _failing_upstream(_raw_packet: bytes, _qname: str, _qtype: int) -> bytes:
            raise RuntimeError("Upstream DNS must NOT be called for localhost loopback")

        proxy = LocalDnsProxyServer(
            host="127.0.0.1",
            port=0,
            policy_provider=lambda: DnsPolicyConfig(
                age_tier="9-11",
                safe_search_enabled=True,
                device_locked=True,
                device_lock_reason="Máy đang khóa cứng.",
            ),
            upstream_resolver=_failing_upstream,
        )
        await proxy.start()
        port = int(proxy.bound_port or 0)
        try:
            loop = asyncio.get_running_loop()

            async def _udp_q(domain: str, qtype: int) -> dict:
                pkt = build_dns_query_packet(domain, qtype=qtype, tx_id=0x6060)

                def _send() -> bytes:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    sock.settimeout(2.0)
                    try:
                        sock.sendto(pkt, ("127.0.0.1", port))
                        data, _ = sock.recvfrom(4096)
                        return data
                    finally:
                        sock.close()

                raw = await loop.run_in_executor(None, _send)
                return parse_dns_response_summary(raw)

            res_a = await _udp_q("localhost", DNS_TYPE_A)
            self.assertEqual(res_a["rcode"], RCODE_NOERROR)
            self.assertEqual(res_a["answers"][0]["type"], "A")
            self.assertEqual(res_a["answers"][0]["value"], "127.0.0.1")

            res_aaaa = await _udp_q("localhost", DNS_TYPE_AAAA)
            self.assertEqual(res_aaaa["rcode"], RCODE_NOERROR)
            self.assertEqual(res_aaaa["answers"][0]["type"], "AAAA")
            self.assertEqual(res_aaaa["answers"][0]["value"], "::1")

            res_sub = await _udp_q("app.localhost", DNS_TYPE_A)
            self.assertEqual(res_sub["rcode"], RCODE_NOERROR)
            self.assertEqual(res_sub["answers"][0]["value"], "127.0.0.1")

            # External domains remain blocked under device_locked=True
            res_ext = await _udp_q("www.google.com", DNS_TYPE_A)
            self.assertEqual(res_ext["rcode"], RCODE_NXDOMAIN)
        finally:
            await proxy.stop()

    async def test_cap_dns_response_ttls_preserves_pointers_and_skips_edns_opt(self) -> None:
        from ogk_agent.dns_proxy import (
            DNS_TYPE_A,
            DNS_TYPE_CNAME,
            RCODE_NOERROR,
            _build_rr,
            build_dns_query_packet,
            cap_dns_response_ttls,
            encode_dns_name,
            parse_dns_query,
            parse_dns_response_summary,
        )

        qname = "www.example.com"
        query = build_dns_query_packet(qname, qtype=DNS_TYPE_A, tx_id=0x55AA)
        q = parse_dns_query(query)
        assert q is not None

        cname_rr = _build_rr(b"\xc0\x0c", DNS_TYPE_CNAME, encode_dns_name("cdn.example.com"), ttl=3600)
        a_rr = _build_rr("cdn.example.com", DNS_TYPE_A, b"\x5d\xb8\xd8\x22", ttl=1800)
        opt_rr = _build_rr(b"\x00", 41, b"", ttl=0x00008000, rclass=4096)

        header = b"\x55\xaa\x81\x80\x00\x01\x00\x02\x00\x00\x00\x01"
        question_sec = query[12:]
        raw_resp = header + question_sec + cname_rr + a_rr + opt_rr

        capped = cap_dns_response_ttls(raw_resp, max_ttl=5)
        self.assertEqual(len(capped), len(raw_resp))
        summary = parse_dns_response_summary(capped)
        self.assertTrue(summary["valid"])
        self.assertEqual(summary["rcode"], RCODE_NOERROR)
        self.assertEqual(len(summary["answers"]), 2)
        self.assertEqual(summary["answers"][0]["type"], "CNAME")
        self.assertEqual(summary["answers"][0]["ttl"], "5")
        self.assertEqual(summary["answers"][1]["type"], "A")
        self.assertEqual(summary["answers"][1]["ttl"], "5")
        self.assertEqual(capped[-6:-2], b"\x00\x00\x80\x00")

    async def test_resolve_wire_test_query_distinguishes_a_cname_aaaa(self) -> None:
        from ogk_agent.dns_proxy import (
            DNS_TYPE_A,
            DNS_TYPE_AAAA,
            DNS_TYPE_CNAME,
            DnsPolicyConfig,
            LocalDnsProxyServer,
        )

        proxy = LocalDnsProxyServer(
            policy_provider=lambda: DnsPolicyConfig(
                age_tier="12-14",
                safe_search_enabled=True,
                category_policies={
                    "education": "allow",
                    "social": "allow",
                    "games": "block",
                    "entertainment": "limit",
                    "inappropriate": "block",
                    "uncategorized": "block",
                },
            )
        )

        sub_a = await proxy.resolve_wire_test_query("www.facebook.com", DNS_TYPE_A, try_upstream=False)
        sub_cname = await proxy.resolve_wire_test_query("www.facebook.com", DNS_TYPE_CNAME, try_upstream=False)
        sub_aaaa = await proxy.resolve_wire_test_query("www.facebook.com", DNS_TYPE_AAAA, try_upstream=False)
        apex_a = await proxy.resolve_wire_test_query("hust.edu.vn", DNS_TYPE_A, try_upstream=False)
        apex_cname = await proxy.resolve_wire_test_query("hust.edu.vn", DNS_TYPE_CNAME, try_upstream=False)
        apex_aaaa = await proxy.resolve_wire_test_query("hust.edu.vn", DNS_TYPE_AAAA, try_upstream=False)
        ss_a = await proxy.resolve_wire_test_query("www.google.com", DNS_TYPE_A, try_upstream=False)
        ss_cname = await proxy.resolve_wire_test_query("www.google.com", DNS_TYPE_CNAME, try_upstream=False)
        ss_aaaa = await proxy.resolve_wire_test_query("www.google.com", DNS_TYPE_AAAA, try_upstream=False)
        blk_aaaa = await proxy.resolve_wire_test_query("roblox.com", DNS_TYPE_AAAA, try_upstream=False)

        self.assertEqual([a["type"] for a in sub_a["wireResponse"]["answers"]], ["CNAME", "A"])
        self.assertEqual([a["type"] for a in sub_cname["wireResponse"]["answers"]], ["CNAME"])
        self.assertEqual([a["type"] for a in sub_aaaa["wireResponse"]["answers"]], ["AAAA"])

        self.assertEqual([a["type"] for a in apex_a["wireResponse"]["answers"]], ["A"])
        self.assertEqual(apex_cname["wireResponse"]["answers"], [])
        self.assertEqual(apex_cname["wireResponse"]["qtype"], "CNAME")
        self.assertEqual([a["type"] for a in apex_aaaa["wireResponse"]["answers"]], ["AAAA"])

        self.assertEqual([a["type"] for a in ss_a["wireResponse"]["answers"]], ["CNAME", "A"])
        self.assertEqual([a["type"] for a in ss_cname["wireResponse"]["answers"]], ["CNAME"])
        self.assertEqual([a["type"] for a in ss_aaaa["wireResponse"]["answers"]], ["CNAME"])

        self.assertEqual(blk_aaaa["action"], "block")
        self.assertEqual(blk_aaaa["qtype"], "AAAA")
        self.assertEqual(blk_aaaa["wireResponse"]["rcodeLabel"], "NXDOMAIN")

    async def test_repeated_toggles_and_domain_assignment_apply_wire_immediately(self) -> None:
        from ogk_agent.dns_proxy import _build_rr

        state_cfg = {
            "social": "block",
            "games": "block",
            "education": "allow",
            "entertainment": "limit",
            "inappropriate": "block",
            "uncategorized": "block",
        }
        overrides: dict[str, str] = {}

        async def _fake_upstream(raw_packet: bytes, qname: str, qtype: int) -> bytes:
            question = parse_dns_query(raw_packet)
            assert question is not None
            ip_bytes = socket.inet_pton(socket.AF_INET, "104.18.2.20")
            rr = _build_rr(qname, DNS_TYPE_A, ip_bytes, ttl=3600)
            return build_dns_response(raw_packet, question, rcode=RCODE_NOERROR, answers=[rr])

        proxy = LocalDnsProxyServer(
            policy_provider=lambda: DnsPolicyConfig(
                age_tier="9-11",
                safe_search_enabled=True,
                category_policies=dict(state_cfg),
                domain_category_overrides=dict(overrides),
            ),
            upstream_resolver=_fake_upstream,
        )

        # Toggle 1: block -> allow (must return NOERROR and cap upstream TTL 3600 -> 5s)
        r1 = await proxy.resolve_wire_test_query("www.facebook.com", DNS_TYPE_A)
        self.assertEqual(r1["wireResponse"]["rcodeLabel"], "NXDOMAIN")
        state_cfg["social"] = "allow"
        r2 = await proxy.resolve_wire_test_query("www.facebook.com", DNS_TYPE_A)
        self.assertEqual(r2["wireResponse"]["rcodeLabel"], "NOERROR")
        self.assertEqual(r2["wireResponse"]["answers"][0]["ttl"], "5")

        # Toggle 2 & 3: allow -> block -> limit -> block
        state_cfg["social"] = "block"
        r3 = await proxy.resolve_wire_test_query("www.facebook.com", DNS_TYPE_A)
        self.assertEqual(r3["wireResponse"]["rcodeLabel"], "NXDOMAIN")
        state_cfg["social"] = "limit"
        r4 = await proxy.resolve_wire_test_query("www.facebook.com", DNS_TYPE_A)
        self.assertEqual(r4["wireResponse"]["rcodeLabel"], "NOERROR")
        state_cfg["social"] = "block"
        r5 = await proxy.resolve_wire_test_query("www.facebook.com", DNS_TYPE_A)
        self.assertEqual(r5["wireResponse"]["rcodeLabel"], "NXDOMAIN")

        # Assign new domain to blocked group 'games' and re-assign existing 'roblox.com' to 'education'
        overrides["new-game-portal.example.net"] = "games"
        overrides["roblox.com"] = "education"
        r_new = await proxy.resolve_wire_test_query("play.new-game-portal.example.net", DNS_TYPE_A)
        self.assertEqual(r_new["wireResponse"]["rcodeLabel"], "NXDOMAIN")
        r_reassigned = await proxy.resolve_wire_test_query("roblox.com", DNS_TYPE_A)
        self.assertEqual(r_reassigned["wireResponse"]["rcodeLabel"], "NOERROR")


class TestSystemDnsAndDohEnforcer(unittest.TestCase):
    def test_sanitize_and_windows_scripts_cover_ipv4_ipv6_and_doh_browsers(self) -> None:
        cleaned = sanitize_dns_servers(
            ["127.0.0.1", "8.8.8.8", "::1", "2001:4860:4860::8888", "8.8.8.8", "bad-ip"]
        )
        self.assertEqual(cleaned, ["8.8.8.8", "2001:4860:4860::8888"])

        apply_ps = build_windows_apply_dns_script(ipv6_proxy_listening=True)
        self.assertIn("GetAllNetworkInterfaces", apply_ps)
        self.assertIn("validate=no", apply_ps)
        self.assertIn("AddressFamily IPv4", apply_ps)
        self.assertIn("AddressFamily IPv6", apply_ps)
        self.assertIn("@('127.0.0.1')", apply_ps)
        self.assertIn("@('::1')", apply_ps)
        self.assertIn("ipconfig /flushdns", apply_ps)

        cmds = build_windows_restore_dns_commands(
            [
                {
                    "ifIndex": 12,
                    "name": "Wi-Fi",
                    "ipv4Servers": ["1.1.1.1", "127.0.0.1"],
                    "ipv6Servers": ["2606:4700:4700::1111", "::1"],
                },
                {
                    "ifIndex": 15,
                    "name": "Ethernet",
                    "ipv4Servers": [],
                    "ipv6Servers": [],
                },
            ]
        )
        self.assertEqual(
            cmds,
            [
                "Set-DnsClientServerAddress -InterfaceIndex 12 -ResetServerAddresses",
                "Set-DnsClientServerAddress -InterfaceIndex 12 -ServerAddresses @('1.1.1.1','2606:4700:4700::1111')",
                "Set-DnsClientServerAddress -InterfaceIndex 15 -ResetServerAddresses",
            ],
        )

        doh_ps = build_windows_disable_doh_script()
        clear_ps = build_windows_clear_doh_script()
        for marker in (
            "Google\\Chrome",
            "Microsoft\\Edge",
            "BraveSoftware\\Brave-Browser",
            "Policies\\Chromium",
            "CocCoc\\Browser",
            "Opera Software",
            "Policies\\Vivaldi",
            "BuiltInDnsClientEnabled",
            "DnsOverHttpsMode",
            "QuicAllowed",
            "EnableAutoDoh",
            "Firefox\\DNSOverHTTPS",
        ):
            self.assertIn(marker, doh_ps)
            self.assertIn(marker, clear_ps)

        # Verify Facebook and companion social CDN domains are all blocked when social='block'
        proxy = LocalDnsProxyServer(
            policy_provider=lambda: DnsPolicyConfig(
                age_tier="12-14",
                category_policies={"social": "block"},
            )
        )
        for social_host in (
            "facebook.com",
            "www.facebook.com",
            "m.facebook.com",
            "static.xx.fbcdn.net",
            "connect.facebook.net",
            "fb.com",
            "m.me",
            "tiktokcdn.com",
        ):
            dec = proxy.evaluate_domain(social_host, DNS_TYPE_A)
            self.assertEqual(dec["action"], "block", social_host)
            self.assertEqual(dec["categoryId"], "social", social_host)

    def test_windows_apply_preserves_original_backup_and_restore_cleans_up(self) -> None:
        import json
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            enforcer = SystemDnsAndDohEnforcer(data_dir)
            ps_calls: list[str] = []

            def _fake_ps(script: str, timeout: float = 12.0):
                ps_calls.append(script)
                if "ConvertTo-Json" in script:
                    # First apply sees ISP DNS; second apply simulates loopback already set
                    if len(ps_calls) <= 2:
                        payload = {
                            "backup": [
                                {
                                    "ifIndex": 7,
                                    "name": "Wi-Fi",
                                    "servers": ["192.168.1.1"],
                                    "ipv4Servers": ["192.168.1.1"],
                                    "ipv6Servers": ["fe80::1"],
                                }
                            ],
                            "updated": ["Wi-Fi"],
                        }
                    else:
                        payload = {
                            "backup": [
                                {
                                    "ifIndex": 7,
                                    "name": "Wi-Fi",
                                    "servers": ["127.0.0.1"],
                                    "ipv4Servers": ["127.0.0.1"],
                                    "ipv6Servers": ["::1"],
                                }
                            ],
                            "updated": ["Wi-Fi"],
                        }
                    return 0, json.dumps(payload), ""
                return 0, "", ""

            with (
                patch("ogk_agent.system_enforcer.sys.platform", "win32"),
                patch("ogk_agent.system_enforcer.is_process_elevated", return_value=True),
                patch("ogk_agent.system_enforcer._run_powershell", side_effect=_fake_ps),
            ):
                res1 = enforcer.apply(
                    dns_port=53, dns_proxy_running=True, ipv6_proxy_listening=True
                )
                self.assertTrue(res1["systemDnsEnforced"])
                self.assertTrue(res1["dohBrowserPolicyEnforced"])
                self.assertTrue(res1["ipv6DnsHandled"])
                self.assertTrue(res1["backupPresent"])
                self.assertEqual(res1["adaptersUpdated"], ["Wi-Fi"])

                backup_file = data_dir / "system_dns_backup.json"
                self.assertTrue(backup_file.exists())

                # Second apply must NEVER overwrite original backup with loopback addresses
                enforcer.apply(
                    dns_port=53, dns_proxy_running=True, ipv6_proxy_listening=True
                )
                saved = json.loads(backup_file.read_text(encoding="utf-8"))
                self.assertEqual(saved[0]["ipv4Servers"], ["192.168.1.1"])
                self.assertEqual(saved[0]["ipv6Servers"], ["fe80::1"])

                # Restore must apply original IPv4 + IPv6 servers, clear DoH policies, and remove backup
                res_restore = enforcer.restore()
                self.assertFalse(res_restore["systemDnsEnforced"])
                self.assertFalse(res_restore["dohBrowserPolicyEnforced"])
                self.assertFalse(res_restore["backupPresent"])
                self.assertFalse(backup_file.exists())
                joined = "\n".join(ps_calls)
                self.assertIn("@('192.168.1.1','fe80::1')", joined)
                self.assertIn("Remove-ItemProperty", joined)

    def test_resolve_windows_powershell_exe_without_path(self) -> None:
        import os
        from unittest.mock import patch
        from ogk_agent.system_enforcer import _resolve_windows_powershell_exe

        with tempfile.TemporaryDirectory() as tmp:
            fake_root = Path(tmp)
            ps_path = fake_root / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
            ps_path.parent.mkdir(parents=True, exist_ok=True)
            ps_path.write_text("dummy", encoding="utf-8")
            with patch.dict(os.environ, {"SystemRoot": str(fake_root), "PATH": ""}, clear=False):
                self.assertEqual(_resolve_windows_powershell_exe(), str(ps_path))

    def test_run_powershell_uses_encoded_command_and_devnull(self) -> None:
        import base64
        import subprocess
        from unittest.mock import MagicMock, patch
        from ogk_agent.system_enforcer import _run_powershell

        fake_proc = MagicMock(returncode=0, stdout="ok", stderr="")
        with patch("ogk_agent.system_enforcer.subprocess.run", return_value=fake_proc) as mock_run:
            rc, out, err = _run_powershell("Write-Output 'ok'")
        self.assertEqual((rc, out, err), (0, "ok", ""))
        args, kwargs = mock_run.call_args
        cmd = args[0]
        self.assertIn("-EncodedCommand", cmd)
        encoded_val = cmd[cmd.index("-EncodedCommand") + 1]
        self.assertEqual(base64.b64decode(encoded_val).decode("utf-16le"), "Write-Output 'ok'")
        self.assertIs(kwargs.get("stdin"), subprocess.DEVNULL)
        self.assertGreaterEqual(float(kwargs.get("timeout", 0)), 45.0)

    def test_tail_warning_error_log_handler_keeps_only_3_latest_warning_or_error(self) -> None:
        import logging
        from ogk_agent.log_handler import TailWarningErrorFileHandler

        with tempfile.TemporaryDirectory() as tmp:
            log_file = Path(tmp) / "agent_service.log"
            # Pre-populate with stale INFO lines + older WARNING lines
            log_file.write_text(
                "\n".join(
                    [
                        "2026-12-11 10:00:00,000 [INFO] ogk_agent.dns_proxy: boot info",
                        "2026-12-11 10:01:00,000 [WARNING] ogk_agent.sync: stale warning 1",
                        "2026-12-11 10:02:00,000 [INFO] httpx: noise",
                        "2026-12-11 10:03:00,000 [ERROR] ogk_agent.sync: stale error 2",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            handler = TailWarningErrorFileHandler(log_file, max_entries=3)
            handler.setFormatter(
                logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
            )
            test_logger = logging.getLogger("ogk_agent.test_tail_log")
            test_logger.handlers = [handler]
            test_logger.setLevel(logging.INFO)
            test_logger.propagate = False

            test_logger.info("info message must not be written")
            test_logger.warning("warn A")
            test_logger.info("another info ignored")
            test_logger.error("err B")
            test_logger.warning("warn C")

            content = log_file.read_text(encoding="utf-8")
            self.assertNotIn("[INFO]", content)
            self.assertNotIn("stale warning 1", content)
            self.assertNotIn("stale error 2", content)
            lines = [ln for ln in content.splitlines() if ln.strip()]
            self.assertEqual(len(lines), 3)
            self.assertIn("warn A", lines[0])
            self.assertIn("err B", lines[1])
            self.assertIn("warn C", lines[2])


try:
    import pydantic as _pydantic  # noqa: F401

    HAS_PYDANTIC = True
except ImportError:
    HAS_PYDANTIC = False


@unittest.skipUnless(HAS_PYDANTIC, "pydantic not installed in minimal test env")
class TestHydratedSha256RenameDetection(unittest.TestCase):
    def test_hydrate_computes_real_sha256_and_kills_renamed_process(self) -> None:
        from ogk_agent.process_monitor import scan_and_enforce_processes
        from ogk_shared.schemas import AgeTierId, AppRuleSchema, PolicyBundleSchema, utc_iso

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            notepad_exe = tmp_dir / "notepad.exe"
            renamed_game = tmp_dir / "game.exe"
            payload = b"REAL-WIN-NOTEPAD-BINARY-BYTES" * 100
            notepad_exe.write_bytes(payload)
            shutil.copyfile(notepad_exe, renamed_game)

            policy = PolicyBundleSchema(
                deviceId="pc-test",
                policyVersion=1,
                childName="An",
                childAge=10,
                deviceName="PC-Test",
                consentDate="01/01/2026",
                ageTier=AgeTierId.AGE_9_11,
                dailyLimitMinutes=120,
                bonusMinutes=0,
                entertainmentRemaining=30,
                limitPausedToday=False,
                lockedByParent=False,
                safeSearchEnabled=True,
                apps=[
                    AppRuleSchema(
                        id="app-notepad",
                        name="Notepad / Ghi chú",
                        verification="SHA-256 tự động",
                        category="Học tập",
                        scheduleText="Đang khóa kiểm thử",
                        enabled=False,
                        iconType="math",
                        executableNames=["notepad.exe"],
                        sha256Hashes=[],
                    )
                ],
                webCategories=[],
                updatedAt=utc_iso(),
            )

            fake_proc = _FakeProcess(9912, "game.exe", str(renamed_game))
            report = scan_and_enforce_processes(
                policy,
                enforce_strict=True,
                allow_kill=True,
                extra_search_dirs=[tmp_dir],
                process_iter_fn=lambda _attrs: [fake_proc],
            )
            self.assertEqual(report.blocked_detected, ["game.exe"])
            self.assertEqual(report.terminated_pids, [9912])
            self.assertTrue(fake_proc.terminated)
            self.assertEqual(report.matched_events[0]["appId"], "app-notepad")
            self.assertEqual(report.matched_events[0]["matchedBy"], "sha256")

    def test_discover_real_installed_and_running_apps(self) -> None:
        from ogk_agent.process_monitor import discover_installed_and_running_apps

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            chrome_bin = root / "chrome.exe"
            chrome_bytes = b"REAL-CHROME-BINARY-SAMPLE-BYTES" * 16
            chrome_bin.write_bytes(chrome_bytes)
            chrome_bin.chmod(0o755)

            game_bin = root / "minecraft.exe"
            game_bytes = b"REAL-MINECRAFT-BINARY-SAMPLE" * 16
            game_bin.write_bytes(game_bytes)
            game_bin.chmod(0o755)

            noisy_bin = root / "svchost.exe"
            noisy_bin.write_bytes(b"NOISY-WINDOWS-DAEMON")
            noisy_bin.chmod(0o755)

            desktop_entry = root / "anki.desktop"
            anki_bin = root / "anki"
            anki_bin.write_bytes(b"REAL-ANKI-STUDY-APP" * 10)
            anki_bin.chmod(0o755)
            desktop_entry.write_text(
                f"[Desktop Entry]\nName=Anki Flashcards\nExec={anki_bin} %f\nCategories=Education;\n",
                encoding="utf-8",
            )

            running_game = _FakeProcess(5510, "minecraft.exe", str(game_bin))
            running_no_exe = _FakeProcess(5511, "zalo.exe", None)
            running_daemon = _FakeProcess(100, "svchost.exe", str(noisy_bin))

            items = discover_installed_and_running_apps(
                extra_search_dirs=[root],
                process_iter_fn=lambda _attrs: [running_game, running_no_exe, running_daemon],
            )
            by_exe = {item["executableName"]: item for item in items}

            self.assertNotIn("svchost.exe", by_exe)
            self.assertIn("chrome.exe", by_exe)
            self.assertEqual(
                by_exe["chrome.exe"]["sha256"],
                hashlib.sha256(chrome_bytes).hexdigest().lower(),
            )
            self.assertEqual(by_exe["chrome.exe"]["category"], "Trình duyệt")

            self.assertIn("minecraft.exe", by_exe)
            self.assertTrue(by_exe["minecraft.exe"]["running"])
            self.assertEqual(by_exe["minecraft.exe"]["category"], "Game")
            self.assertEqual(
                by_exe["minecraft.exe"]["sha256"],
                hashlib.sha256(game_bytes).hexdigest().lower(),
            )

            # Process with exe=None (e.g. elevated/protected handle) must still appear as running=True
            self.assertIn("zalo.exe", by_exe)
            self.assertTrue(by_exe["zalo.exe"]["running"])
            self.assertEqual(by_exe["zalo.exe"]["source"], "running_process")

            self.assertIn("anki", by_exe)
            self.assertEqual(by_exe["anki"]["name"], "Anki Flashcards")
            self.assertEqual(by_exe["anki"]["category"], "Học tập")


class TestStrictDeviceLockdownCore(unittest.TestCase):
    def test_match_rules_device_locked_blocks_enabled_and_unlisted_user_apps(self) -> None:
        rules = [
            {
                "id": "app-study",
                "name": "GeoGebra",
                "category": "Học tập",
                "enabled": True,
                "executableNames": ["GeoGebra.exe"],
                "sha256Hashes": [],
            }
        ]
        # Enabled study app must be blocked when device_locked=True
        study_match = match_executable_against_rules(
            process_name="GeoGebra.exe",
            executable_path="/usr/bin/GeoGebra.exe",
            sha256_hex=None,
            app_rules=rules,
            device_locked=True,
        )
        self.assertIsNotNone(study_match)
        assert study_match is not None
        self.assertEqual(study_match.matched_by, "device_lock")

        # Unlisted user app must also be blocked when device_locked=True
        custom_match = match_executable_against_rules(
            process_name="random_tool.exe",
            executable_path="/tmp/random_tool.exe",
            sha256_hex=None,
            app_rules=rules,
            device_locked=True,
        )
        self.assertIsNotNone(custom_match)
        assert custom_match is not None
        self.assertEqual(custom_match.matched_by, "device_lock")

        # Browsers stay runnable under device_locked=True so localhost:3000 lock UI remains accessible
        self.assertIsNone(
            match_executable_against_rules(
                process_name="chrome.exe",
                executable_path="C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
                sha256_hex=None,
                app_rules=rules,
                device_locked=True,
            )
        )

        # Disabled browser actively hosting localhost:3000 must stay protected; unrelated disabled browser is blocked
        disabled_browser_rules = [
            {
                "id": "app-browser-disabled",
                "name": "Trình duyệt",
                "category": "Trình duyệt",
                "enabled": False,
                "executableNames": ["chrome.exe", "firefox.exe"],
                "sha256Hashes": [],
            }
        ]
        self.assertIsNone(
            match_executable_against_rules(
                process_name="chrome.exe",
                executable_path=None,
                sha256_hex=None,
                app_rules=disabled_browser_rules,
                device_locked=False,
                protected_browser_names={"chrome.exe"},
            )
        )
        self.assertIsNotNone(
            match_executable_against_rules(
                process_name="firefox.exe",
                executable_path=None,
                sha256_hex=None,
                app_rules=disabled_browser_rules,
                device_locked=False,
                protected_browser_names={"chrome.exe"},
            )
        )

        # OS shell, emergency dialers, Windows/VM background services, and OGK-Agent are ALWAYS exempt
        for safe_proc, safe_path in (
            ("explorer.exe", None),
            ("EmergencyDialer.exe", None),
            ("ogk_agent.exe", None),
            ("vm3dservice.exe", r"C:\Windows\System32\vm3dservice.exe"),
            ("OpenConsole.exe", r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.0\OpenConsole.exe"),
            ("ngentask.exe", r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\ngentask.exe"),
            ("customhelper.exe", r"C:\Windows\System32\customhelper.exe"),
        ):
            self.assertIsNone(
                match_executable_against_rules(
                    process_name=safe_proc,
                    executable_path=safe_path,
                    sha256_hex=None,
                    app_rules=rules,
                    device_locked=True,
                ),
                safe_proc,
            )

    def test_device_locked_dns_blocks_normal_domains_and_keeps_safety_exceptions(self) -> None:
        server = LocalDnsProxyServer(
            policy_provider=lambda: DnsPolicyConfig(
                safe_search_enabled=True,
                device_locked=True,
                device_lock_reason="Máy đang khóa theo lệnh Phụ huynh.",
            )
        )

        # Normal educational / news / search domains must be blocked during lockdown
        for domain in ("vnexpress.net", "vi.wikipedia.org", "www.google.com", "youtube.com"):
            decision = server.evaluate_domain(domain)
            self.assertEqual(decision["action"], "block", domain)
            self.assertEqual(decision["rcode"], "NXDOMAIN", domain)

        # Protected safety helpline & *.edu.vn domains + localhost remain allowed
        for safe_domain in ("hanoi.edu.vn", "moet.gov.vn", "tongdai111.vn", "localhost"):
            decision = server.evaluate_domain(safe_domain)
            self.assertEqual(decision["action"], "allow", safe_domain)
            self.assertEqual(decision["rcode"], "NOERROR", safe_domain)


@unittest.skipUnless(HAS_PYDANTIC, "pydantic not installed in minimal test env")
class TestStrictDeviceLockdown(unittest.TestCase):
    def test_device_locked_kills_all_user_apps_preserving_system_and_emergency(self) -> None:
        from ogk_agent.process_monitor import scan_and_enforce_processes
        from ogk_shared.schemas import AgeTierId, AppRuleSchema, PolicyBundleSchema, utc_iso

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            study_bin = root / "GeoGebra.exe"
            study_bin.write_bytes(b"GEOGEBRA-STUDY-APP")
            browser_bin = root / "chrome.exe"
            browser_bin.write_bytes(b"CHROME-BROWSER-APP")
            custom_bin = root / "random_tool.exe"
            custom_bin.write_bytes(b"UNREGISTERED-USER-APP")
            explorer_bin = root / "explorer.exe"
            explorer_bin.write_bytes(b"WINDOWS-SHELL")
            emergency_bin = root / "EmergencyDialer.exe"
            emergency_bin.write_bytes(b"EMERGENCY-111")
            agent_bin = root / "ogk_agent.exe"
            agent_bin.write_bytes(b"OGK-AGENT-SELF")

            policy = PolicyBundleSchema(
                deviceId="pc-lock-test",
                policyVersion=2,
                childName="An",
                childAge=10,
                deviceName="PC-Lock",
                consentDate="03/12/2026",
                ageTier=AgeTierId.AGE_9_11,
                dailyLimitMinutes=90,
                bonusMinutes=0,
                entertainmentRemaining=45,
                limitPausedToday=False,
                lockedByParent=True,
                safeSearchEnabled=True,
                apps=[
                    AppRuleSchema(
                        id="app-study",
                        name="GeoGebra",
                        verification="SHA-256",
                        category="Học tập",
                        scheduleText="Luôn cho phép",
                        enabled=True,
                        iconType="math",
                        executableNames=["GeoGebra.exe"],
                        sha256Hashes=[hashlib.sha256(b"GEOGEBRA-STUDY-APP").hexdigest()],
                    ),
                    AppRuleSchema(
                        id="app-browser",
                        name="Chrome",
                        verification="SHA-256",
                        category="Trình duyệt",
                        scheduleText="Bình thường",
                        enabled=True,
                        iconType="browser",
                        executableNames=["chrome.exe"],
                        sha256Hashes=[hashlib.sha256(b"CHROME-BROWSER-APP").hexdigest()],
                    ),
                ],
                webCategories=[],
                updatedAt=utc_iso(),
            )

            p_study = _FakeProcess(2001, "GeoGebra.exe", str(study_bin))
            p_browser = _FakeProcess(
                2002, "chrome.exe", str(browser_bin), cmdline=["chrome.exe", "http://localhost:3000"]
            )
            p_custom = _FakeProcess(2003, "random_tool.exe", str(custom_bin))
            p_explorer = _FakeProcess(2004, "explorer.exe", str(explorer_bin))
            p_emergency = _FakeProcess(2005, "EmergencyDialer.exe", str(emergency_bin))
            p_agent = _FakeProcess(2006, "ogk_agent.exe", str(agent_bin))

            report = scan_and_enforce_processes(
                policy,
                enforce_strict=True,
                allow_kill=True,
                device_locked=True,
                process_iter_fn=lambda _attrs: [
                    p_study,
                    p_browser,
                    p_custom,
                    p_explorer,
                    p_emergency,
                    p_agent,
                ],
            )

            self.assertTrue(p_study.terminated)
            self.assertFalse(p_browser.terminated)
            self.assertTrue(p_custom.terminated)
            self.assertFalse(p_explorer.terminated)
            self.assertFalse(p_emergency.terminated)
            self.assertFalse(p_agent.terminated)
            self.assertEqual(set(report.terminated_pids), {2001, 2003})
            self.assertTrue(
                all(evt["matchedBy"] == "device_lock" for evt in report.matched_events)
            )

    def test_disabled_browser_hosting_localhost_3000_is_not_killed(self) -> None:
        from ogk_agent.process_monitor import scan_and_enforce_processes
        from ogk_shared.schemas import AgeTierId, AppRuleSchema, PolicyBundleSchema, utc_iso

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            chrome_bin = root / "chrome.exe"
            chrome_bin.write_bytes(b"CHROME-LOCAL-UI-HOST")
            firefox_bin = root / "firefox.exe"
            firefox_bin.write_bytes(b"FIREFOX-SECONDARY")

            policy = PolicyBundleSchema(
                deviceId="pc-browser-protect",
                policyVersion=1,
                childName="An",
                childAge=10,
                deviceName="PC-Test",
                consentDate="03/12/2026",
                ageTier=AgeTierId.AGE_9_11,
                dailyLimitMinutes=90,
                bonusMinutes=0,
                entertainmentRemaining=30,
                limitPausedToday=False,
                lockedByParent=False,
                safeSearchEnabled=True,
                apps=[
                    AppRuleSchema(
                        id="app-browser-disabled",
                        name="Trình duyệt",
                        verification="SHA-256",
                        category="Trình duyệt",
                        scheduleText="Khóa trình duyệt",
                        enabled=False,
                        iconType="browser",
                        executableNames=["chrome.exe", "firefox.exe"],
                        sha256Hashes=[],
                    )
                ],
                webCategories=[],
                updatedAt=utc_iso(),
            )

            p_chrome_ui = _FakeProcess(
                3001, "chrome.exe", str(chrome_bin), cmdline=["chrome.exe", "http://localhost:3000"]
            )
            p_firefox_other = _FakeProcess(
                3002, "firefox.exe", str(firefox_bin), cmdline=["firefox.exe", "https://example.com"]
            )

            report = scan_and_enforce_processes(
                policy,
                enforce_strict=True,
                allow_kill=True,
                device_locked=False,
                process_iter_fn=lambda _attrs: [p_chrome_ui, p_firefox_other],
            )
            self.assertFalse(p_chrome_ui.terminated)
            self.assertTrue(p_firefox_other.terminated)
            self.assertEqual(report.terminated_pids, [3002])

    def test_discovery_excludes_os_apps_and_blocks_show_reason_only_on_launch(self) -> None:
        from ogk_agent.local_store import AgentLocalStore
        from ogk_agent.process_monitor import (
            build_agent_ui_projections,
            discover_installed_and_running_apps,
        )
        from ogk_shared.schemas import (
            AgeTierId,
            AppRuleSchema,
            BlockedProcessPopupSchema,
            PolicyBundleSchema,
            utc_iso,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Create genuine user apps + OS built-in tools in temp dir
            for fname in ("notepad.exe", "calc.exe", "mspaint.exe", "chrome.exe", "roblox.exe", "zalo.exe"):
                p = root / fname
                p.write_bytes(f"BIN-{fname}".encode("utf-8") * 8)
                p.chmod(0o755)

            discovered = discover_installed_and_running_apps(
                extra_search_dirs=[root],
                process_iter_fn=lambda _attrs: [],
            )
            by_exe = {d["executableName"]: d for d in discovered}
            self.assertIn("notepad.exe", by_exe)
            self.assertEqual(by_exe["notepad.exe"]["appId"], "app-notepad")
            self.assertEqual(by_exe["notepad.exe"]["category"], "Học tập")
            self.assertTrue(bool(by_exe["notepad.exe"]["sha256"]))
            self.assertNotIn("calc.exe", by_exe)
            self.assertNotIn("mspaint.exe", by_exe)
            self.assertIn("chrome.exe", by_exe)
            self.assertEqual(by_exe["chrome.exe"]["category"], "Trình duyệt")
            self.assertIn("roblox.exe", by_exe)
            self.assertEqual(by_exe["roblox.exe"]["category"], "Game")
            self.assertIn("zalo.exe", by_exe)
            self.assertEqual(by_exe["zalo.exe"]["category"], "Giải trí")

            # Disabled individual app must NOT emit proactive blockReasons before launch
            policy = PolicyBundleSchema(
                deviceId="pc-popup-once",
                policyVersion=1,
                childName="An",
                childAge=10,
                deviceName="PC-Test",
                consentDate="03/12/2026",
                ageTier=AgeTierId.AGE_9_11,
                dailyLimitMinutes=90,
                bonusMinutes=0,
                entertainmentRemaining=30,
                limitPausedToday=False,
                lockedByParent=False,
                safeSearchEnabled=True,
                apps=[
                    AppRuleSchema(
                        id="os-roblox-1",
                        name="Roblox",
                        verification="SHA-256",
                        category="Học tập",  # parent-customized category
                        scheduleText="Đang khóa",
                        enabled=False,
                        iconType="math",
                        executableNames=["roblox.exe"],
                        sha256Hashes=[],
                        blockReason="Chỉ chơi sau khi làm xong bài tập Toán.",
                        source="parent_custom",
                    )
                ],
                webCategories=[],
                updatedAt=utc_iso(),
            )
            _, reasons = build_agent_ui_projections(policy, fail_open_active=False)
            app_reason = next((r for r in reasons if r.kind == "app"), None)
            self.assertIsNotNone(app_reason)
            self.assertEqual(app_reason.reason, "Chỉ chơi sau khi làm xong bài tập Toán.")

            store = AgentLocalStore(root / "agent.db")
            store.save_policy(policy, signature_valid=True)

            # Parent custom category must survive subsequent OS app rescan merge
            merged = store.merge_discovered_apps(discovered)
            roblox_rule = next(r for r in merged if r.id == "os-roblox-1")
            self.assertEqual(roblox_rule.category, "Học tập")
            self.assertEqual(roblox_rule.source, "parent_custom")

            # Launch 1 (PID 7001): recorded once -> ack -> same PID ignored -> heartbeat/sync/discovery keep acked -> Launch 2 (PID 7002) pops up once again
            p1 = BlockedProcessPopupSchema(
                id="pop-1",
                appId="os-roblox-1",
                appName="Roblox",
                processName="roblox.exe",
                matchedBy="process_name",
                pid=7001,
                reason="Chỉ chơi sau khi làm xong bài tập Toán.",
                occurredAt=utc_iso(),
                terminated=True,
                acknowledged=False,
            )
            self.assertTrue(store.record_blocked_popup(p1))
            # Duplicate unacked launch suppressed
            self.assertFalse(store.record_blocked_popup(p1.model_copy(update={"id": "pop-1b"})))
            store.acknowledge_blocked_popup("pop-1")
            self.assertEqual([p for p in store.list_blocked_popups() if not p.acknowledged], [])

            # 60s heartbeat / policy sync & OS app discovery must NEVER re-open dismissed popups
            store.save_policy(policy.model_copy(update={"policyVersion": 6}), signature_valid=True)
            store.merge_discovered_apps(discovered)
            self.assertEqual([p for p in store.list_blocked_popups() if not p.acknowledged], [])

            # Same PID lingering ignored after ack
            self.assertFalse(store.record_blocked_popup(p1.model_copy(update={"id": "pop-1c"})))
            # Fresh launch (new PID 7002) displays reason once again
            self.assertTrue(store.record_blocked_popup(p1.model_copy(update={"id": "pop-2", "pid": 7002})))

            # Multiple concurrent device_lock popups must consolidate into 1 unacked popup (never stack 10+)
            lock_pop_1 = BlockedProcessPopupSchema(
                id="lock-pop-1",
                appId="lock-word.exe",
                appName="word.exe",
                processName="word.exe",
                matchedBy="device_lock",
                pid=8001,
                reason="Máy đang bị khóa.",
                occurredAt=utc_iso(),
                terminated=True,
                acknowledged=False,
            )
            lock_pop_2 = lock_pop_1.model_copy(
                update={"id": "lock-pop-2", "appId": "lock-spotify.exe", "appName": "spotify.exe", "processName": "spotify.exe", "pid": 8002}
            )
            self.assertTrue(store.record_blocked_popup(lock_pop_1))
            self.assertFalse(store.record_blocked_popup(lock_pop_2))

    def test_uncategorized_discovered_apps_default_to_khac_and_unblocked(self) -> None:
        from ogk_agent.local_store import AgentLocalStore
        from ogk_agent.process_monitor import (
            classify_discovered_app,
            discover_installed_and_running_apps,
        )
        from ogk_shared.schemas import AgeTierId, AppRuleSchema, PolicyBundleSchema, utc_iso

        self.assertEqual(
            classify_discovered_app("7-Zip File Manager", "7zFM.exe"),
            ("Khác", "other"),
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            util_bin = root / "myutility.exe"
            util_bin.write_bytes(b"CUSTOM-UTIL-BIN" * 8)
            util_bin.chmod(0o755)

            discovered = discover_installed_and_running_apps(
                extra_search_dirs=[root],
                process_iter_fn=lambda _attrs: [],
            )
            by_exe = {d["executableName"]: d for d in discovered}
            self.assertIn("myutility.exe", by_exe)
            self.assertEqual(by_exe["myutility.exe"]["category"], "Khác")
            self.assertEqual(by_exe["myutility.exe"]["iconType"], "other")

            store = AgentLocalStore(root / "agent_khac.db")
            legacy_policy = PolicyBundleSchema(
                deviceId="pc-khac",
                policyVersion=1,
                childName="An",
                childAge=10,
                deviceName="PC-Khac",
                consentDate="03/12/2026",
                ageTier=AgeTierId.AGE_9_11,
                dailyLimitMinutes=90,
                bonusMinutes=0,
                entertainmentRemaining=30,
                limitPausedToday=False,
                lockedByParent=False,
                safeSearchEnabled=True,
                apps=[
                    AppRuleSchema(
                        id="os-myutility",
                        name="myutility",
                        verification="SHA-256",
                        category="Giải trí",
                        scheduleText="Đang cho phép (từ máy trẻ)",
                        enabled=True,
                        iconType="video",
                        executableNames=["myutility.exe"],
                        sha256Hashes=[],
                        source="os_discovery",
                    )
                ],
                webCategories=[],
                updatedAt=utc_iso(),
            )
            store.save_policy(legacy_policy, signature_valid=True)

            merged = store.merge_discovered_apps(discovered)
            util_rule = next(r for r in merged if "myutility.exe" in r.executableNames)
            self.assertEqual(util_rule.category, "Khác")
            self.assertEqual(util_rule.iconType, "other")
            self.assertTrue(util_rule.enabled)

            # Parent custom override must survive subsequent OS rescans
            custom_policy = legacy_policy.model_copy(
                update={
                    "policyVersion": 2,
                    "apps": [
                        util_rule.model_copy(
                            update={
                                "category": "Học tập",
                                "iconType": "math",
                                "enabled": False,
                                "source": "parent_custom",
                            }
                        )
                    ],
                }
            )
            store.save_policy(custom_policy, signature_valid=True)
            merged_custom = store.merge_discovered_apps(discovered)
            custom_rule = next(r for r in merged_custom if "myutility.exe" in r.executableNames)
            self.assertEqual(custom_rule.category, "Học tập")
            self.assertFalse(custom_rule.enabled)
            self.assertEqual(custom_rule.source, "parent_custom")

    def test_refresh_401_clears_stale_credentials_keeping_policy(self) -> None:
        import httpx
        from ogk_agent.config import AgentSettings
        from ogk_agent.local_store import AgentLocalStore
        from ogk_agent.sync_worker import AgentSyncWorker

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = AgentLocalStore(root / "agent_401.db")
            try:
                store.save_credentials(
                    device_id="dev-stale-1",
                    device_fingerprint="fp-stale",
                    access_token="old-access-token",
                    refresh_token="old-refresh-token",
                    policy_version=5,
                    child_id="child-1",
                    policy_hmac_key="hmac-123",
                )
                self.assertEqual(store.get_state_row()["access_token"], "old-access-token")

                def _handler(request: httpx.Request) -> httpx.Response:
                    return httpx.Response(401, json={"detail": "Refresh token invalid"})

                transport = httpx.MockTransport(_handler)
                async def _run() -> bool:
                    async with httpx.AsyncClient(base_url="https://127.0.0.1:8443", transport=transport) as client:
                        settings = AgentSettings(OGK_LOCAL_TOKEN="test-local-token")
                        worker = AgentSyncWorker(store, settings, http_client=client)
                        return await worker.refresh_tokens(client=client)

                refreshed = asyncio.run(_run())
                self.assertFalse(refreshed)
                after = store.get_state_row()
                self.assertEqual(after["access_token"], "")
                self.assertEqual(after["refresh_token"], "")
                self.assertEqual(int(after["policy_version"]), 5)
            finally:
                store.close()

    def test_set_locked_by_parent_false_clears_schedule_and_quota_locks(self) -> None:
        from ogk_agent.local_store import AgentLocalStore

        with tempfile.TemporaryDirectory() as tmp:
            store = AgentLocalStore(Path(tmp) / "agent_unlock.db")
            try:
                policy = store.get_policy()
                # Force every 30-min slot across 7x48 to disallowed so schedule_disallowed is True
                policy.scheduleMatrix = [[False for _ in range(48)] for _ in range(7)]
                policy.lockedByParent = True
                store.save_policy(policy, signature_valid=True)

                state_before = store.get_state_row()
                self.assertEqual(int(state_before["locked_by_parent"]), 1)
                self.assertEqual(int(state_before["schedule_locked"]), 1)

                store.set_locked_by_parent(False)
                state_after = store.get_state_row()
                self.assertEqual(int(state_after["locked_by_parent"]), 0)
                self.assertEqual(int(state_after["schedule_locked"]), 0)
                self.assertEqual(int(state_after["quota_locked"]), 0)
                self.assertTrue(store.get_policy().limitPausedToday)
            finally:
                store.close()

    def test_set_locked_by_parent_false_auto_resumes_limit_when_time_remains(self) -> None:
        from ogk_agent.local_store import AgentLocalStore

        with tempfile.TemporaryDirectory() as tmp:
            store = AgentLocalStore(Path(tmp) / "agent_unlock_resume.db")
            try:
                policy = store.get_policy()
                policy.scheduleMatrix = [[True for _ in range(48)] for _ in range(7)]
                policy.weekdayLimitMinutes = 90
                policy.weekendLimitMinutes = 90
                policy.dailyLimitMinutes = 90
                policy.usedMinutesToday = 10
                policy.lockedByParent = True
                policy.limitPausedToday = True
                store.save_policy(policy, signature_valid=True)

                store.set_locked_by_parent(False)
                state_after = store.get_state_row()
                self.assertEqual(int(state_after["locked_by_parent"]), 0)
                self.assertEqual(int(state_after["schedule_locked"]), 0)
                self.assertEqual(int(state_after["quota_locked"]), 0)
                self.assertFalse(store.get_policy().limitPausedToday)
            finally:
                store.close()

    def test_save_policy_schedule_lock_sets_notice_and_telemetry_immediately(self) -> None:
        from ogk_agent.local_store import AgentLocalStore

        with tempfile.TemporaryDirectory() as tmp:
            store = AgentLocalStore(Path(tmp) / "agent_sched_immediate.db")
            try:
                policy = store.get_policy()
                policy.limitPausedToday = False
                policy.scheduleMatrix = [[False for _ in range(48)] for _ in range(7)]
                policy.policyVersion += 1
                store.save_policy(policy, signature_valid=True)

                state_locked = store.get_state_row()
                self.assertEqual(int(state_locked["schedule_locked"]), 1)
                notice = store.get_active_notice()
                self.assertIsNotNone(notice)
                assert notice is not None
                self.assertTrue(notice.id.startswith("sched-"))
                events = store.get_unsynced_events(limit=20)
                self.assertTrue(any(ev.eventType == "schedule_locked" for ev in events))

                policy.scheduleMatrix = [[True for _ in range(48)] for _ in range(7)]
                policy.policyVersion += 1
                store.save_policy(policy, signature_valid=True)

                state_unlocked = store.get_state_row()
                self.assertEqual(int(state_unlocked["schedule_locked"]), 0)
                self.assertIsNone(store.get_active_notice())
                events_after = store.get_unsynced_events(limit=20)
                self.assertTrue(any(ev.eventType == "schedule_unlocked" for ev in events_after))
            finally:
                store.close()


    def test_repeated_web_toggles_and_domain_add_apply_immediately_in_proxy(self) -> None:
        from ogk_agent.config import AgentSettings
        from ogk_agent.dns_proxy import DNS_TYPE_A, LocalDnsProxyServer
        from ogk_agent.local_store import AgentLocalStore
        from ogk_agent.sync_worker import AgentSyncWorker, build_dns_policy_from_store
        from ogk_shared.schemas import DomainCatalogRuleOverrideSchema, WebPolicy

        with tempfile.TemporaryDirectory() as tmp:
            store = AgentLocalStore(Path(tmp) / "agent_repeat_web.db")
            try:
                settings = AgentSettings(OGK_LOCAL_TOKEN="test-local-token")
                proxy = LocalDnsProxyServer(
                    policy_provider=lambda: build_dns_policy_from_store(store, settings)
                )

                def _set_social_and_eval(social_policy: WebPolicy, domain: str = "www.facebook.com") -> str:
                    p = store.get_policy()
                    updated_cats = [
                        c.model_copy(update={"policy": social_policy})
                        if c.id == "social"
                        else c
                        for c in p.webCategories
                    ]
                    next_bundle = p.model_copy(
                        update={
                            "policyVersion": p.policyVersion + 1,
                            "webCategories": updated_cats,
                        }
                    )
                    store.save_policy(next_bundle, signature_valid=True)
                    return proxy.evaluate_domain(domain, DNS_TYPE_A)["action"]

                # Multiple consecutive toggles: block -> allow -> block -> limit -> block
                self.assertEqual(_set_social_and_eval(WebPolicy.BLOCK), "block")
                self.assertEqual(_set_social_and_eval(WebPolicy.ALLOW), "allow")
                self.assertEqual(_set_social_and_eval(WebPolicy.BLOCK), "block")
                self.assertEqual(_set_social_and_eval(WebPolicy.LIMIT), "allow")
                self.assertEqual(_set_social_and_eval(WebPolicy.BLOCK), "block")

                # Adding a brand-new domain into blocked group 'games' applies immediately (exact + subdomain)
                cur = store.get_policy()
                with_override = cur.model_copy(
                    update={
                        "policyVersion": cur.policyVersion + 1,
                        "domainCatalogOverrides": [
                            DomainCatalogRuleOverrideSchema(
                                domain="new-game-portal.example.net",
                                categoryId="games",
                                note="Custom game site",
                                deleted=False,
                            ),
                            DomainCatalogRuleOverrideSchema(
                                domain="roblox.com",
                                categoryId="education",
                                note="Re-assigned to education",
                                deleted=False,
                            ),
                        ],
                    }
                )
                self.assertNotEqual(
                    AgentSyncWorker._dns_policy_signature(cur),
                    AgentSyncWorker._dns_policy_signature(with_override),
                )
                store.save_policy(with_override, signature_valid=True)
                self.assertEqual(
                    proxy.evaluate_domain("new-game-portal.example.net", DNS_TYPE_A)["action"],
                    "block",
                )
                self.assertEqual(
                    proxy.evaluate_domain("play.new-game-portal.example.net", DNS_TYPE_A)["action"],
                    "block",
                )
                self.assertEqual(
                    proxy.evaluate_domain("roblox.com", DNS_TYPE_A)["action"],
                    "allow",
                )
            finally:
                store.close()

    def test_notepad_discovery_retains_multi_variant_hashes(self) -> None:
        from ogk_agent.process_monitor import discover_installed_and_running_apps

        with tempfile.TemporaryDirectory() as tmp:
            dir_a = Path(tmp) / "sys32"
            dir_b = Path(tmp) / "store"
            dir_a.mkdir()
            dir_b.mkdir()
            np_a = dir_a / "notepad.exe"
            np_b = dir_b / "notepad.exe"
            np_a.write_bytes(b"CLASSIC-SYSTEM32-NOTEPAD" * 10)
            np_b.write_bytes(b"WINDOWS11-STORE-NOTEPAD" * 10)
            np_a.chmod(0o755)
            np_b.chmod(0o755)
            sha_a = compute_file_sha256(np_a)
            sha_b = compute_file_sha256(np_b)
            assert sha_a and sha_b and sha_a != sha_b

            discovered = discover_installed_and_running_apps(
                extra_search_dirs=[dir_a, dir_b],
                process_iter_fn=lambda _attrs: [_FakeProcess(7100, "notepad.exe", str(np_b))],
            )
            np_entry = next(
                (item for item in discovered if item["executableName"] == "notepad.exe"),
                None,
            )
            self.assertIsNotNone(np_entry)
            assert np_entry is not None
            self.assertEqual(np_entry["appId"], "app-notepad")
            self.assertEqual(np_entry["category"], "Học tập")
            self.assertTrue(np_entry["running"])
            all_shas = {np_entry.get("sha256"), *np_entry.get("extraSha256s", [])}
            all_paths = {np_entry.get("executablePath"), *np_entry.get("extraExecutablePaths", [])}
            self.assertIn(sha_a, all_shas)
            self.assertIn(sha_b, all_shas)
            self.assertIn(str(np_a), all_paths)
            self.assertIn(str(np_b), all_paths)


if __name__ == "__main__":
    unittest.main()
