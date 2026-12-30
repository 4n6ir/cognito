import importlib.util
import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parent.parent / "lambda_code/dashboard"


def load_module():
    boto3 = Mock()
    errors = type("BotoCoreError", (Exception,), {})
    client_error = type("ClientError", (Exception,), {})
    botocore_exceptions = Mock(BotoCoreError=errors, ClientError=client_error)
    spec = importlib.util.spec_from_file_location("ip_controls", ROOT / "ip_controls.py")
    ip_controls = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ip_controls)
    index_spec = importlib.util.spec_from_file_location("dashboard_index", ROOT / "index.py")
    module = importlib.util.module_from_spec(index_spec)
    with patch.dict(sys.modules, {
        "boto3": boto3, "botocore": Mock(), "botocore.config": Mock(),
        "botocore.exceptions": botocore_exceptions, "ip_controls": ip_controls,
    }), patch.dict(os.environ, {
        "STATE_TABLE": "state", "THREAT_TABLE": "threat", "FEEDBACK_TABLE": "feedback",
        "USER_POOL_ID": "pool", "PRIMARY_SECRET": "primary", "REPLICA_SECRET": "replica",
    }):
        index_spec.loader.exec_module(module)
    return module


def event(path, method="GET", body=None, origin="https://iam.4n6ir.com"):
    return {
        "rawPath": path,
        "requestContext": {"http": {"method": method}},
        "headers": {"origin": origin, "content-type": "application/json"},
        "body": json.dumps(body or {}),
    }


class DashboardTest(unittest.TestCase):
    def setUp(self):
        self.module = load_module()
        self.module.state = Mock()
        self.primary = Mock()
        self.module.clients = {"us-east-1": self.primary, "us-west-2": Mock()}

    def test_function_url_requires_identity_session(self):
        with patch.object(self.module, "authenticate", side_effect=self.module.AuthError("missing")):
            result = self.module.handler(event("/"), None)
            self.assertEqual(result["statusCode"], 302)
            self.assertEqual(result["headers"]["location"], "/login")
            result = self.module.handler(event("/api/overview"), None)
            self.assertEqual(result["statusCode"], 401)

    def test_authentication_service_outage_returns_503_not_login_redirect(self):
        with patch.object(self.module, "authenticate", side_effect=self.module.ServiceError("unavailable")):
            result = self.module.handler(event("/"), None)
            self.assertEqual(result["statusCode"], 503)
            self.assertNotIn("location", result["headers"])

    def test_authentication_requires_active_userinfo_and_current_group(self):
        self.module.state.get_item.return_value = {"Item": {
            "username": "sub", "access": "token", "expires": 9999999999,
        }}
        request = event("/")
        request["cookies"] = ["__Host-session=opaque"]
        with patch.object(self.module, "user_info", return_value={"sub": "sub"}), \
             patch.object(self.module, "group_names", return_value=["Dashboard"]):
            with self.assertRaises(self.module.AuthError):
                self.module.authenticate(request)
        with patch.object(self.module, "user_info", return_value={"sub": "sub"}), \
             patch.object(self.module, "group_names", return_value=["Identity"]):
            self.assertEqual(self.module.authenticate(request), "sub")
        with patch.object(self.module, "user_info", return_value={"sub": "different"}), \
             patch.object(self.module, "group_names", return_value=["Identity"]):
            with self.assertRaises(self.module.AuthError):
                self.module.authenticate(request)

    def test_callback_rejects_bad_state_before_exchange(self):
        request = event("/callback")
        request["rawQueryString"] = "code=abc&state=attacker"
        request["cookies"] = ["__Host-flow=victim"]
        with patch.object(self.module, "oauth_token") as exchange:
            self.assertEqual(self.module.handler(request, None)["statusCode"], 401)
            exchange.assert_not_called()
            self.module.state.delete_item.assert_not_called()

    def test_callback_consumes_flow_once_and_denies_nonadmin(self):
        request = event("/callback")
        request["rawQueryString"] = "code=abc&state=state"
        request["cookies"] = ["__Host-flow=state"]
        self.module.state.delete_item.return_value = {"Attributes": {
            "verifier": "verifier", "expires": 9999999999,
        }}
        with patch.object(self.module, "oauth_token", return_value={"access_token": "token", "expires_in": 900}), \
             patch.object(self.module, "user_info", return_value={"sub": "sub"}), \
             patch.object(self.module, "group_names", return_value=["Dashboard"]):
            self.assertEqual(self.module.handler(request, None)["statusCode"], 403)
        self.module.state.put_item.assert_not_called()
        self.assertEqual(self.module.state.delete_item.call_args.kwargs["ReturnValues"], "ALL_OLD")

    def test_callback_creates_bounded_opaque_session_for_identity_member(self):
        request = event("/callback")
        request["rawQueryString"] = "code=abc&state=state"
        request["cookies"] = ["__Host-flow=state"]
        self.module.state.delete_item.return_value = {"Attributes": {
            "verifier": "verifier", "expires": 9999999999,
        }}
        with patch.object(self.module, "oauth_token", return_value={"access_token": "token", "expires_in": 3600}) as exchange, \
             patch.object(self.module, "user_info", return_value={"sub": "sub"}), \
             patch.object(self.module, "group_names", return_value=["Identity"]), \
             patch.object(self.module.time, "time", return_value=1000):
            result = self.module.handler(request, None)
        self.assertEqual(result["statusCode"], 302)
        self.assertEqual(exchange.call_args.args[0]["code_verifier"], "verifier")
        item = self.module.state.put_item.call_args.kwargs["Item"]
        self.assertEqual(item["expires"], 1900)
        self.assertEqual(item["username"], "sub")
        self.assertNotIn("token", " ".join(result["cookies"]))
        self.assertTrue(any("Secure; HttpOnly; SameSite=Lax" in value for value in result["cookies"]))

    def test_url_request_cannot_trigger_scheduled_reconciliation(self):
        request = event("/api/overview")
        request["action"] = "reconcile"
        with patch.object(self.module, "authenticate", side_effect=self.module.AuthError("missing")), \
             patch.object(self.module.ip_controls, "reconcile") as reconcile:
            self.assertEqual(self.module.handler(request, None)["statusCode"], 401)
            reconcile.assert_not_called()

    def test_scheduled_reconciliation_propagates_failures(self):
        with patch.object(self.module.ip_controls, "reconcile", side_effect=ValueError("list full")):
            with self.assertRaisesRegex(ValueError, "list full"):
                self.module.handler({"action": "reconcile"}, None)

    def test_rejects_cross_origin_post_before_group_change(self):
        request = event("/api/group", "POST", {"username": "user"}, origin="https://evil.example")
        with patch.object(self.module, "authenticate", return_value="admin"):
            result = self.module.handler(request, None)
        self.assertEqual(result["statusCode"], 400)
        self.primary.admin_add_user_to_group.assert_not_called()

    def test_only_confirmed_verified_users_can_be_added_or_removed(self):
        self.primary.admin_get_user.return_value = {
            "Username": "target", "UserStatus": "UNCONFIRMED",
            "UserAttributes": [{"Name": "email_verified", "Value": "true"}],
        }
        with self.assertRaisesRegex(ValueError, "confirmed"):
            self.module.change_group({"username": "target", "group": "Beta", "action": "add"}, "admin")
        self.primary.admin_get_user.return_value["UserStatus"] = "CONFIRMED"
        self.primary.admin_get_user.return_value["UserAttributes"] = [
            {"Name": "email_verified", "Value": "false"},
        ]
        with self.assertRaisesRegex(ValueError, "verified"):
            self.module.change_group({"username": "target", "group": "Beta", "action": "remove"}, "admin")
        self.primary.admin_add_user_to_group.assert_not_called()
        self.primary.admin_remove_user_from_group.assert_not_called()
        self.primary.admin_get_user.return_value["UserAttributes"][0]["Value"] = "true"
        self.module.change_group({"username": "target", "group": "Beta", "action": "add"}, "admin")
        self.primary.admin_add_user_to_group.assert_called_once_with(
            UserPoolId="pool", Username="target", GroupName="Beta"
        )

    def test_group_not_managed_by_cdk_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "Invalid"):
            self.module.change_group({"username": "target", "group": "unmanaged", "action": "add"}, "admin")
        self.primary.admin_get_user.assert_not_called()

    def test_user_listing_includes_only_confirmed_verified_accounts(self):
        page = {
            "Users": [
                {"Username": "one", "UserStatus": "CONFIRMED", "Attributes": [
                    {"Name": "email", "Value": "one@example.com"},
                    {"Name": "email_verified", "Value": "true"},
                ]},
                {"Username": "two", "UserStatus": "CONFIRMED", "Attributes": [
                    {"Name": "email_verified", "Value": "false"},
                ]},
                {"Username": "three", "UserStatus": "UNCONFIRMED", "Attributes": [
                    {"Name": "email_verified", "Value": "true"},
                ]},
            ],
            "PaginationToken": "next",
        }
        with patch.object(self.module, "cognito_read", return_value=page):
            result = self.module.users(event("/api/users"))
        self.assertEqual(result, {
            "users": [{"username": "one", "email": "one@example.com"}],
            "next": "next",
        })

    def test_feedback_reports_each_regions_health_and_sample_status(self):
        table = Mock()
        table.scan.return_value = {"Items": [{
            "expires": 9999999999, "event_type": "Bounce", "occurred_at": "2026-01-01",
        }], "LastEvaluatedKey": {"event_id": "next"}}
        ses = Mock()
        ses.get_account.return_value = {"SendingEnabled": True, "ProductionAccessEnabled": True}
        cloudwatch = Mock()
        cloudwatch.get_metric_data.return_value = {"MetricDataResults": [
            {"Id": "bounce", "Values": []}, {"Id": "complaint", "Values": []},
        ]}
        boto3 = Mock()
        boto3.resource.return_value.Table.return_value = table
        boto3.client.side_effect = lambda name, **kwargs: ses if name == "sesv2" else cloudwatch
        with patch.object(self.module, "boto3", boto3), \
             patch.dict(os.environ, {"FEEDBACK_TABLE": "feedback"}):
            result = self.module.feedback()
        for region in ("us-east-1", "us-west-2"):
            self.assertEqual(result[region]["feedback"]["sample_counts"], {"Bounce": 1})
            self.assertTrue(result[region]["feedback"]["partial"])
            self.assertTrue(result[region]["account"]["SendingEnabled"])
            self.assertNotIn("feedback_alarm", result[region])
        self.assertEqual(cloudwatch.get_metric_data.call_count, 2)


if __name__ == "__main__":
    unittest.main()
