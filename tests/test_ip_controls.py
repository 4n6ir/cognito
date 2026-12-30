import importlib.util
import json
import unittest
from pathlib import Path
from unittest.mock import Mock, call


path = Path(__file__).resolve().parent.parent / "lambda_code/dashboard/ip_controls.py"
spec = importlib.util.spec_from_file_location("ip_controls", path)
ip_controls = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ip_controls)


class IpControlsTest(unittest.TestCase):
    def setUp(self):
        self.client = Mock()
        self.state = Mock()
        self.evidence = Mock()
        self.evidence.scan.return_value = {"Items": [{
            "account_id": "one",
            "expires": 5000,
            "signup_events": json.dumps([
                {"EventContextData": {"IpAddress": "8.8.8.8"}},
                {"EventContextData": {"IpAddress": "8.8.8.8"}},
                {"EventContextData": {"IpAddress": "10.0.0.1"}},
            ]),
        }]}
        self.risk = {
            "AccountTakeoverRiskConfiguration": {"Actions": {"HighAction": {"EventAction": "BLOCK"}}},
            "CompromisedCredentialsRiskConfiguration": {"Actions": {"EventAction": "BLOCK"}},
            "RiskExceptionConfiguration": {
                "BlockedIPRangeList": ["9.9.9.9/32"],
                "SkippedIPRangeList": ["1.1.1.1/32"],
            },
        }
        self.client.describe_risk_configuration.return_value = {"RiskConfiguration": self.risk}

    def test_recommendations_deduplicate_signup_events_and_ignore_expired(self):
        self.evidence.scan.return_value["Items"].append({
            "account_id": "two", "expires": 900, "signup_events": json.dumps([
                {"EventContextData": {"IpAddress": "8.8.8.8"}},
            ]),
        })
        self.assertEqual(ip_controls.recommendations(self.evidence, now=1000), {
            "8.8.8.8": {"count": 1, "last_expires": 5000},
        })

    def test_block_preserves_existing_risk_and_allow_lists(self):
        self.evidence.scan.return_value["Items"][0]["expires"] = 9999999999
        ip_controls.block(self.client, "pool", self.state, self.evidence, "8.8.8.8")
        request = self.client.set_risk_configuration.call_args.kwargs
        self.assertEqual(request["RiskExceptionConfiguration"], {
            "BlockedIPRangeList": ["9.9.9.9/32", "8.8.8.8/32"],
            "SkippedIPRangeList": ["1.1.1.1/32"],
        })
        self.assertEqual(
            request["AccountTakeoverRiskConfiguration"],
            self.risk["AccountTakeoverRiskConfiguration"],
        )
        self.assertEqual(
            request["CompromisedCredentialsRiskConfiguration"],
            self.risk["CompromisedCredentialsRiskConfiguration"],
        )

    def test_capacity_limit_preserves_state(self):
        self.evidence.scan.return_value["Items"][0]["expires"] = 9999999999
        self.risk["RiskExceptionConfiguration"]["BlockedIPRangeList"] = ["9.9.9.9/32"] * 200
        with self.assertRaisesRegex(ValueError, "200-range"):
            ip_controls.block(self.client, "pool", self.state, self.evidence, "8.8.8.8")
        self.state.put_item.assert_not_called()
        self.client.set_risk_configuration.assert_not_called()

    def test_allow_exception_prevents_a_conflicting_block(self):
        self.evidence.scan.return_value["Items"][0]["expires"] = 9999999999
        self.risk["RiskExceptionConfiguration"]["SkippedIPRangeList"] = ["8.8.8.0/24"]
        with self.assertRaisesRegex(ValueError, "allow exception"):
            ip_controls.block(self.client, "pool", self.state, self.evidence, "8.8.8.8")
        self.state.put_item.assert_not_called()

    def test_manual_unblock_preserves_other_blocks_and_allow_list(self):
        self.state.get_item.return_value = {"Item": {"id": "block#8.8.8.8/32"}}
        self.risk["RiskExceptionConfiguration"]["BlockedIPRangeList"].append("8.8.8.8/32")
        ip_controls.unblock(self.client, "pool", self.state, "8.8.8.8")
        self.assertEqual(
            self.client.set_risk_configuration.call_args.kwargs["RiskExceptionConfiguration"],
            {"BlockedIPRangeList": ["9.9.9.9/32"], "SkippedIPRangeList": ["1.1.1.1/32"]},
        )
        self.state.delete_item.assert_called_once_with(Key={"id": "block#8.8.8.8/32"})

    def test_reconcile_removes_only_managed_expired_addresses(self):
        self.evidence.scan.return_value = {"Items": []}
        self.state.scan.return_value = {"Items": [{"id": "block#8.8.8.8/32", "status": "active"}]}
        self.risk["RiskExceptionConfiguration"]["BlockedIPRangeList"].append("8.8.8.8/32")
        self.assertEqual(ip_controls.reconcile(self.client, "pool", self.state, self.evidence), 1)
        self.assertEqual(
            self.client.set_risk_configuration.call_args.kwargs["RiskExceptionConfiguration"],
            {"BlockedIPRangeList": ["9.9.9.9/32"], "SkippedIPRangeList": ["1.1.1.1/32"]},
        )
        self.state.delete_item.assert_called_once_with(Key={"id": "block#8.8.8.8/32"})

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

    def test_reconcile_restores_active_block_while_evidence_remains(self):
        self.evidence.scan.return_value["Items"][0]["expires"] = 9999999999
        self.state.scan.return_value = {"Items": [{"id": "block#8.8.8.8/32", "status": "active"}]}
        self.assertEqual(ip_controls.reconcile(self.client, "pool", self.state, self.evidence), 0)
        self.assertEqual(
            self.client.set_risk_configuration.call_args.kwargs[
                "RiskExceptionConfiguration"
            ]["BlockedIPRangeList"],
            ["9.9.9.9/32", "8.8.8.8/32"],
        )
        self.state.delete_item.assert_not_called()

    def test_reconcile_completes_interrupted_manual_unblock(self):
        self.evidence.scan.return_value["Items"][0]["expires"] = 9999999999
        self.state.scan.return_value = {"Items": [{"id": "block#8.8.8.8/32", "status": "removing"}]}
        self.risk["RiskExceptionConfiguration"]["BlockedIPRangeList"].append("8.8.8.8/32")
        self.assertEqual(ip_controls.reconcile(self.client, "pool", self.state, self.evidence), 1)
        self.assertEqual(
            self.client.set_risk_configuration.call_args.kwargs[
                "RiskExceptionConfiguration"
            ]["BlockedIPRangeList"],
            ["9.9.9.9/32"],
        )
        self.state.delete_item.assert_called_once_with(Key={"id": "block#8.8.8.8/32"})


if __name__ == "__main__":
    unittest.main()
