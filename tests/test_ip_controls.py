import importlib.util
import json
import unittest
from pathlib import Path
from unittest.mock import Mock, call, patch


path = Path(__file__).resolve().parent.parent / "lambda_code/dashboard/ip_controls.py"
spec = importlib.util.spec_from_file_location("ip_controls", path)
ip_controls = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ip_controls)


class IpControlsTest(unittest.TestCase):
    def setUp(self):
        self.client = Mock()
        self.state = Mock()
        self.evidence = Mock()
        self.items = {}
        self.state.scan.side_effect = lambda **kwargs: {"Items": list(self.items.values())}
        self.state.get_item.side_effect = lambda Key, **kwargs: {"Item": self.items.get(Key["id"])}
        self.state.put_item.side_effect = lambda Item: self.items.update({Item["id"]: dict(Item)})
        self.state.delete_item.side_effect = lambda Key: self.items.pop(Key["id"], None)
        self.state.update_item.side_effect = self.update_item
        self.risk = {
            "AccountTakeoverRiskConfiguration": {"Actions": {"HighAction": {"EventAction": "BLOCK"}}},
            "CompromisedCredentialsRiskConfiguration": {"Actions": {"EventAction": "BLOCK"}},
            "RiskExceptionConfiguration": {
                "BlockedIPRangeList": ["9.9.9.9/32"],
                "SkippedIPRangeList": ["1.1.1.1/32"],
            },
        }
        self.client.describe_risk_configuration.side_effect = lambda **kwargs: {"RiskConfiguration": self.risk}
        self.client.set_risk_configuration.side_effect = self.set_risk
        self.evidence.scan.return_value = {"Items": []}

    def set_risk(self, **kwargs):
        self.risk["RiskExceptionConfiguration"] = kwargs["RiskExceptionConfiguration"]

    def update_item(self, Key, **kwargs):
        item = self.items[Key["id"]]
        values = kwargs["ExpressionAttributeValues"]
        if ":expires" in values:
            item.setdefault("expires", values[":expires"])
            return {"Attributes": dict(item)}
        item["status"] = "active"
        if ":now" in values:
            item["blocked_at"] = values[":now"]

    def evidence_item(self, address, recorded, *, account="one", expires=9999999999):
        return {
            "account_id": account, "recorded_at_ns": recorded, "expires": expires,
            "signup_events": json.dumps([{"EventContextData": {"IpAddress": address}}]),
        }

    def test_recommendations_deduplicate_signup_events_and_ignore_expired(self):
        item = self.evidence_item("8.8.8.8", 10, expires=5000)
        item["signup_events"] = json.dumps([
            {"EventContextData": {"IpAddress": "8.8.8.8"}},
            {"EventContextData": {"IpAddress": "8.8.8.8"}},
            {"EventContextData": {"IpAddress": "10.0.0.1"}},
        ])
        self.evidence.scan.return_value["Items"] = [
            item, self.evidence_item("8.8.8.8", 20, account="expired", expires=900),
        ]
        self.assertEqual(ip_controls.recommendations(self.evidence, now=1000), {
            "8.8.8.8": {"count": 1, "last_expires": 5000, "last_seen": 10},
        })

    def test_reconcile_selects_200_newest_and_preserves_allow_and_other_risk_settings(self):
        self.evidence.scan.return_value["Items"] = [
            self.evidence_item(f"8.8.8.{i}", i, account=str(i)) for i in range(1, 202)
        ] + [self.evidence_item("1.1.1.1", 999, account="allowed")]
        self.risk["RiskExceptionConfiguration"]["BlockedIPRangeList"] = ["9.9.9.9/32"] * 200
        ip_controls.reconcile(self.client, "pool", self.state, self.evidence)
        request = self.client.set_risk_configuration.call_args.kwargs
        blocks = request["RiskExceptionConfiguration"]["BlockedIPRangeList"]
        self.assertEqual(len(blocks), 200)
        self.assertEqual(blocks[0], "8.8.8.201/32")
        self.assertNotIn("8.8.8.1/32", blocks)
        self.assertNotIn("1.1.1.1/32", blocks)
        self.assertNotIn("9.9.9.9/32", blocks)
        self.assertEqual(request["RiskExceptionConfiguration"]["SkippedIPRangeList"], ["1.1.1.1/32"])
        self.assertEqual(request["AccountTakeoverRiskConfiguration"], self.risk["AccountTakeoverRiskConfiguration"])
        self.assertEqual(request["CompromisedCredentialsRiskConfiguration"], self.risk["CompromisedCredentialsRiskConfiguration"])

    def test_unblock_persists_until_newer_evidence_and_backfills(self):
        self.evidence.scan.return_value["Items"] = [
            self.evidence_item(f"8.8.8.{i}", i, account=str(i)) for i in range(1, 202)
        ]
        ip_controls.reconcile(self.client, "pool", self.state, self.evidence)
        ip_controls.unblock(self.client, "pool", self.state, self.evidence, "8.8.8.201")
        self.assertNotIn("8.8.8.201/32", self.risk["RiskExceptionConfiguration"]["BlockedIPRangeList"])
        self.assertIn("8.8.8.1/32", self.risk["RiskExceptionConfiguration"]["BlockedIPRangeList"])
        self.assertEqual(self.items["block#8.8.8.201/32"]["status"], "suppressed")
        ip_controls.reconcile(self.client, "pool", self.state, self.evidence)
        self.assertNotIn("8.8.8.201/32", self.risk["RiskExceptionConfiguration"]["BlockedIPRangeList"])
        self.evidence.scan.return_value["Items"].append(self.evidence_item("8.8.8.201", 202, account="new"))
        ip_controls.reconcile(self.client, "pool", self.state, self.evidence)
        self.assertIn("8.8.8.201/32", self.risk["RiskExceptionConfiguration"]["BlockedIPRangeList"])
        self.assertNotIn("8.8.8.1/32", self.risk["RiskExceptionConfiguration"]["BlockedIPRangeList"])
        self.assertEqual(self.items["block#8.8.8.201/32"]["status"], "active")

    def test_expired_evidence_removes_managed_but_retains_external_blocks(self):
        self.evidence.scan.return_value["Items"] = [self.evidence_item("8.8.8.8", 10, expires=5000)]
        with patch.object(ip_controls.time, "time", return_value=1000):
            ip_controls.reconcile(self.client, "pool", self.state, self.evidence)
        with patch.object(ip_controls.time, "time", return_value=5000):
            ip_controls.reconcile(self.client, "pool", self.state, self.evidence)
        self.assertEqual(self.risk["RiskExceptionConfiguration"]["BlockedIPRangeList"], ["9.9.9.9/32"])
        self.assertNotIn("block#8.8.8.8/32", self.items)

    def test_latest_evidence_extends_block_lifetime(self):
        self.evidence.scan.return_value["Items"] = [
            self.evidence_item("8.8.8.8", 10, expires=1500),
            self.evidence_item("8.8.8.8", 20, account="new", expires=3000),
        ]
        with patch.object(ip_controls.time, "time", return_value=2000):
            ip_controls.reconcile(self.client, "pool", self.state, self.evidence)
        self.assertIn("8.8.8.8/32", self.risk["RiskExceptionConfiguration"]["BlockedIPRangeList"])
        with patch.object(ip_controls.time, "time", return_value=3000):
            ip_controls.reconcile(self.client, "pool", self.state, self.evidence)
        self.assertNotIn("8.8.8.8/32", self.risk["RiskExceptionConfiguration"]["BlockedIPRangeList"])

    def test_unblock_removes_overlapping_external_range_and_keeps_other_external_blocks(self):
        self.evidence.scan.return_value["Items"] = [self.evidence_item("8.8.8.8", 10)]
        self.risk["RiskExceptionConfiguration"]["BlockedIPRangeList"] = ["8.8.8.8/32", "8.8.8.0/24", "9.9.9.9/32"]
        ip_controls.unblock(self.client, "pool", self.state, self.evidence, "8.8.8.8")
        self.assertEqual(self.risk["RiskExceptionConfiguration"]["BlockedIPRangeList"], ["9.9.9.9/32"])

    def test_legacy_evidence_uses_recorded_time_for_ordering(self):
        item = self.evidence_item("8.8.8.8", 10)
        del item["recorded_at_ns"]
        item["recorded_at"] = 100
        self.evidence.scan.return_value["Items"] = [item]
        self.assertEqual(ip_controls.recommendations(self.evidence)["8.8.8.8"]["last_seen"], 100_000_000_000)

    def test_reconcile_recovers_after_failed_cognito_update(self):
        self.evidence.scan.return_value["Items"] = [self.evidence_item("8.8.8.8", 10)]
        self.client.set_risk_configuration.side_effect = RuntimeError("unavailable")
        with self.assertRaisesRegex(RuntimeError, "unavailable"):
            ip_controls.reconcile(self.client, "pool", self.state, self.evidence)
        self.assertEqual(self.items["block#8.8.8.8/32"]["status"], "pending")
        self.client.set_risk_configuration.side_effect = self.set_risk
        ip_controls.reconcile(self.client, "pool", self.state, self.evidence)
        self.assertEqual(self.items["block#8.8.8.8/32"]["status"], "active")
        self.assertIn("8.8.8.8/32", self.risk["RiskExceptionConfiguration"]["BlockedIPRangeList"])

    def test_failed_unblock_is_completed_by_reconciliation(self):
        self.evidence.scan.return_value["Items"] = [self.evidence_item("8.8.8.8", 10)]
        ip_controls.reconcile(self.client, "pool", self.state, self.evidence)
        self.client.set_risk_configuration.side_effect = RuntimeError("unavailable")
        with self.assertRaisesRegex(RuntimeError, "unavailable"):
            ip_controls.unblock(self.client, "pool", self.state, self.evidence, "8.8.8.8")
        self.assertEqual(self.items["block#8.8.8.8/32"]["status"], "suppressed")
        self.client.set_risk_configuration.side_effect = self.set_risk
        ip_controls.reconcile(self.client, "pool", self.state, self.evidence)
        self.assertNotIn("8.8.8.8/32", self.risk["RiskExceptionConfiguration"]["BlockedIPRangeList"])

    def test_interrupted_legacy_unblock_remains_suppressed(self):
        self.evidence.scan.return_value["Items"] = [self.evidence_item("8.8.8.8", 10)]
        self.items["block#8.8.8.8/32"] = {"id": "block#8.8.8.8/32", "status": "removing"}
        self.risk["RiskExceptionConfiguration"]["BlockedIPRangeList"].append("8.8.8.8/32")
        ip_controls.reconcile(self.client, "pool", self.state, self.evidence)
        self.assertNotIn("8.8.8.8/32", self.risk["RiskExceptionConfiguration"]["BlockedIPRangeList"])
        self.assertEqual(self.items["block#8.8.8.8/32"]["status"], "suppressed")

    def test_trust_excludes_new_evidence_until_removed_and_preserves_external_range(self):
        self.evidence.scan.return_value["Items"] = [self.evidence_item("8.8.8.8", 10)]
        self.risk["RiskExceptionConfiguration"]["BlockedIPRangeList"].append("8.8.8.0/24")
        with patch.object(ip_controls.time, "time", return_value=1000):
            ip_controls.reconcile(self.client, "pool", self.state, self.evidence)
        self.assertEqual(self.items["block#8.8.8.8/32"]["blocked_at"], 1000)
        with patch.object(ip_controls.time, "time", return_value=1000):
            ip_controls.trust(self.client, "pool", self.state, self.evidence, "8.8.8.8")
        self.assertEqual(self.items["trust#8.8.8.8/32"], {
            "id": "trust#8.8.8.8/32", "expires": 1000 + ip_controls.TRUST_SECONDS,
        })
        self.assertNotIn("8.8.8.8/32", self.risk["RiskExceptionConfiguration"]["BlockedIPRangeList"])
        self.assertIn("8.8.8.0/24", self.risk["RiskExceptionConfiguration"]["BlockedIPRangeList"])
        self.evidence.scan.return_value["Items"].append(self.evidence_item("8.8.8.8", 20, account="new"))
        with patch.object(ip_controls.time, "time", return_value=1001):
            ip_controls.reconcile(self.client, "pool", self.state, self.evidence)
            self.assertNotIn("8.8.8.8/32", self.risk["RiskExceptionConfiguration"]["BlockedIPRangeList"])
            ip_controls.untrust(self.client, "pool", self.state, self.evidence, "8.8.8.8")
        self.assertIn("8.8.8.8/32", self.risk["RiskExceptionConfiguration"]["BlockedIPRangeList"])
        self.assertNotIn("trust#8.8.8.8/32", self.items)

    def test_expired_trust_reblocks_with_current_evidence_even_before_ttl_deletion(self):
        self.evidence.scan.return_value["Items"] = [self.evidence_item("8.8.8.8", 10)]
        self.items["trust#8.8.8.8/32"] = {"id": "trust#8.8.8.8/32", "expires": 2000}
        with patch.object(ip_controls.time, "time", return_value=1999):
            ip_controls.reconcile(self.client, "pool", self.state, self.evidence)
            self.assertNotIn("8.8.8.8/32", self.risk["RiskExceptionConfiguration"]["BlockedIPRangeList"])
        with patch.object(ip_controls.time, "time", return_value=2000):
            ip_controls.reconcile(self.client, "pool", self.state, self.evidence)
        self.assertIn("8.8.8.8/32", self.risk["RiskExceptionConfiguration"]["BlockedIPRangeList"])

    def test_existing_trust_without_expiry_gets_30_days_once(self):
        self.items["trust#8.8.8.8/32"] = {"id": "trust#8.8.8.8/32"}
        items = list(self.items.values())
        self.assertEqual(ip_controls.active_trusts(self.state, items, 1000), {
            "8.8.8.8/32": 1000 + ip_controls.TRUST_SECONDS,
        })
        self.assertEqual(ip_controls.active_trusts(self.state, items, 2000), {
            "8.8.8.8/32": 1000 + ip_controls.TRUST_SECONDS,
        })

    def test_trust_does_not_adopt_external_blocks(self):
        with self.assertRaisesRegex(ValueError, "dashboard-managed"):
            ip_controls.trust(self.client, "pool", self.state, self.evidence, "9.9.9.9")
        self.assertNotIn("trust#9.9.9.9/32", self.items)

    def test_existing_active_block_keeps_unknown_time(self):
        self.evidence.scan.return_value["Items"] = [self.evidence_item("8.8.8.8", 10)]
        self.items["block#8.8.8.8/32"] = {"id": "block#8.8.8.8/32", "status": "active"}
        self.risk["RiskExceptionConfiguration"]["BlockedIPRangeList"].append("8.8.8.8/32")
        ip_controls.reconcile(self.client, "pool", self.state, self.evidence)
        self.assertNotIn("blocked_at", self.items["block#8.8.8.8/32"])

    def test_failed_trust_is_completed_by_reconciliation(self):
        self.evidence.scan.return_value["Items"] = [self.evidence_item("8.8.8.8", 10)]
        ip_controls.reconcile(self.client, "pool", self.state, self.evidence)
        self.client.set_risk_configuration.side_effect = RuntimeError("unavailable")
        with self.assertRaisesRegex(RuntimeError, "unavailable"):
            ip_controls.trust(self.client, "pool", self.state, self.evidence, "8.8.8.8")
        self.assertIn("trust#8.8.8.8/32", self.items)
        self.client.set_risk_configuration.side_effect = self.set_risk
        ip_controls.reconcile(self.client, "pool", self.state, self.evidence)
        self.assertNotIn("8.8.8.8/32", self.risk["RiskExceptionConfiguration"]["BlockedIPRangeList"])

    def test_scan_follows_pagination(self):
        self.evidence.scan.side_effect = [
            {"Items": [], "LastEvaluatedKey": {"account_id": "one"}},
            {"Items": [{"account_id": "two"}]},
        ]
        self.assertEqual(list(ip_controls.scan(self.evidence)), [{"account_id": "two"}])
        self.assertEqual(self.evidence.scan.call_args_list, [
            call(ConsistentRead=True),
            call(ConsistentRead=True, ExclusiveStartKey={"account_id": "one"}),
        ])


if __name__ == "__main__":
    unittest.main()
