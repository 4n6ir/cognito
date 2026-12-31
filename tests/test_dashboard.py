import importlib.util
import json
import os
import sys
import unittest
from html.parser import HTMLParser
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

    def test_dashboard_page_preserves_controls_and_allows_brand_image(self):
        class Elements(HTMLParser):
            def __init__(self):
                super().__init__()
                self.elements = []

            def handle_starttag(self, tag, attrs):
                self.elements.append((tag, dict(attrs)))

        with patch.object(self.module, "authenticate", return_value={"sub": "admin", "email": "a<b@example.com"}):
            result = self.module.handler(event("/"), None)
        document = Elements()
        document.feed(result["body"])
        self.assertIn("<h1>Manage IAM</h1>", result["body"])
        self.assertIn("a&lt;b@example.com", result["body"])
        ids = [attrs["id"] for _, attrs in document.elements if "id" in attrs]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue({
            "status", "logout", "group", "memberships", "groups", "group-users", "more-members",
            "users", "more-users",
            "events", "event-results", "feedback", "feedback-results", "refresh",
            "capacity", "ips",
        }.issubset(ids))
        self.assertIn(("img", {
            "src": "https://cdn.4n6ir.com/uglygreen.png", "alt": "4n6ir logo",
        }), document.elements)
        self.assertIn("img-src https://cdn.4n6ir.com", result["headers"]["content-security-policy"])

    def test_copyright_uses_2027_then_advances_with_the_year(self):
        with patch.object(self.module, "datetime") as clock:
            clock.now.return_value.year = 2026
            self.assertIn("&copy; 2027 4n6ir.com", self.module.page())
            clock.now.return_value.year = 2028
            self.assertIn("&copy; 2028 4n6ir.com", self.module.page())

    def test_dashboard_views_have_matching_controls_and_initial_visibility(self):
        class Elements(HTMLParser):
            def __init__(self):
                super().__init__()
                self.elements = []

            def handle_starttag(self, tag, attrs):
                self.elements.append((tag, dict(attrs)))

        document = Elements()
        document.feed(self.module.page())
        buttons = [attrs for tag, attrs in document.elements if tag == "button" and "data-view" in attrs]
        self.assertIn('data-view="verified-view" aria-controls="verified-view" aria-pressed="false">Users</button>',
                      self.module.page())
        self.assertEqual([button["data-view"] for button in buttons],
                         ["blocked-view", "group-view", "health-view", "login-view", "verified-view"])
        sections = {attrs["id"]: attrs for tag, attrs in document.elements if tag == "section"}
        for button in buttons:
            selected = button["data-view"] == "health-view"
            self.assertEqual(button["aria-controls"], button["data-view"])
            self.assertEqual(button["aria-pressed"], "true" if selected else "false")
            self.assertEqual("hidden" in sections[button["data-view"]], not selected)

    def test_trusted_ips_appear_before_blocked_ips_without_reason_column(self):
        page = self.module.page()
        self.assertLess(page.index("<h3>Trusted IPs</h3>"), page.index("<h3>Blocked IPs</h3>"))
        self.assertNotIn("<th>Reason</th>", page)

    def test_group_options_are_alphabetical_with_dashboard_selected(self):
        class Options(HTMLParser):
            def __init__(self):
                super().__init__()
                self.options = []
                self.current = None

            def handle_starttag(self, tag, attrs):
                if tag == "option":
                    self.current = dict(attrs)

            def handle_data(self, data):
                if self.current is not None:
                    self.options.append((data, self.current))

            def handle_endtag(self, tag):
                if tag == "option":
                    self.current = None

        document = Options()
        document.feed(self.module.page())
        self.assertEqual([name for name, _ in document.options], sorted(self.module.GROUPS))
        self.assertEqual([name for name, attrs in document.options if "selected" in attrs], ["Dashboard"])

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
            self.assertEqual(self.module.authenticate(request), {"sub": "sub"})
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
        with patch.object(self.module, "authenticate", return_value={"sub": "admin"}):
            result = self.module.handler(request, None)
        self.assertEqual(result["statusCode"], 400)
        self.primary.admin_add_user_to_group.assert_not_called()

    def test_unblock_passes_evidence_to_ip_controls(self):
        request = event("/api/unblock", "POST", {"ip": "8.8.8.8"})
        with patch.object(self.module, "authenticate", return_value={"sub": "admin"}), \
             patch.object(self.module.ip_controls, "unblock") as unblock:
            response = self.module.handler(request, None)
        self.assertEqual(response["statusCode"], 200)
        unblock.assert_called_once_with(
            self.primary, "pool", self.module.state, self.module.evidence, "8.8.8.8"
        )

    def test_trust_actions_require_origin_and_use_authenticated_actor(self):
        for path, action in (("/api/trust", "trust"), ("/api/untrust", "untrust")):
            request = event(path, "POST", {"ip": "8.8.8.8"})
            with patch.object(self.module, "authenticate", return_value={"sub": "admin"}), \
                 patch.object(self.module.ip_controls, action) as change:
                self.assertEqual(self.module.handler(request, None)["statusCode"], 200)
                change.assert_called_once_with(
                    self.primary, "pool", self.module.state, self.module.evidence, "8.8.8.8"
                )
                request["headers"]["origin"] = "https://evil.example"
                self.assertEqual(self.module.handler(request, None)["statusCode"], 400)
                self.assertEqual(change.call_count, 1)

    def test_overview_distinguishes_managed_blocks_from_external(self):
        records = [
            {"id": "block#8.8.8.8/32", "status": "active", "blocked_at": 1234},
            {"id": "trust#1.0.0.1/32", "expires": 9999999999},
            {"id": "trust#8.8.4.4/32", "expires": 1},
        ]
        counts = {"8.8.8.8": {"count": 2, "last_expires": 5000}}
        with patch.object(self.module.ip_controls, "query", return_value=iter(records)), \
             patch.object(self.module.ip_controls, "recommendations", return_value=counts), \
             patch.object(self.module, "cognito_read", return_value={"RiskConfiguration": {
                 "RiskExceptionConfiguration": {"BlockedIPRangeList": ["8.8.8.8/32", "9.9.9.0/24"]},
             }}):
            overview = self.module.overview()
        self.assertEqual(overview["trusted"], [{"ip": "1.0.0.1", "expires": 9999999999}])
        self.assertEqual(overview["ips"][0]["reason"], "Unconfirmed signup evidence")
        self.assertEqual(overview["ips"][0]["blocked_at"], 1234)
        self.assertEqual(overview["ips"][0]["last_expires"], 5000)
        self.assertTrue(overview["ips"][0]["can_trust"])
        self.assertEqual(overview["ips"][1]["reason"], "External or unknown")
        self.assertIsNone(overview["ips"][1]["blocked_at"])
        self.assertFalse(overview["ips"][1]["can_trust"])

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

    def test_group_member_listing_is_paginated_and_includes_all_members(self):
        request = event("/api/group-members")
        request["rawQueryString"] = "group=Beta&token=next%2Btoken"
        page = {"Users": [
            {"Username": "one", "UserStatus": "CONFIRMED", "Attributes": [
                {"Name": "email", "Value": "one@example.com"},
            ]},
            {"Username": "two", "UserStatus": "UNCONFIRMED"},
        ], "NextToken": "more"}
        with patch.object(self.module, "authenticate", return_value={"sub": "admin"}), \
             patch.object(self.module, "cognito_read", return_value=page) as read:
            response = self.module.handler(request, None)
        self.assertEqual(response["statusCode"], 200)
        self.assertEqual(json.loads(response["body"]), {
            "users": [
                {"username": "one", "email": "one@example.com", "status": "CONFIRMED"},
                {"username": "two", "email": "", "status": "UNCONFIRMED"},
            ],
            "next": "more",
        })
        read.assert_called_once_with("list_users_in_group", GroupName="Beta", Limit=60, NextToken="next+token")

    def test_group_member_listing_rejects_invalid_queries(self):
        with patch.object(self.module, "authenticate", return_value={"sub": "admin"}), \
             patch.object(self.module, "cognito_read") as read:
            for query in ("", "group=unknown", "group=Beta&group=Agent", "group=Beta&token=a&token=b"):
                request = event("/api/group-members")
                request["rawQueryString"] = query
                self.assertEqual(self.module.handler(request, None)["statusCode"], 400)
            read.assert_not_called()

    def test_feedback_reports_each_regions_health_and_sample_status(self):
        table = Mock()
        table.query.return_value = {"Items": [{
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
        self.assertEqual(table.query.call_count, 2)
        self.assertEqual(table.query.call_args.kwargs, {
            "ConsistentRead": True,
            "Limit": 1000,
            "KeyConditionExpression": "#collection = :collection",
            "ExpressionAttributeNames": {"#collection": "collection"},
            "ExpressionAttributeValues": {":collection": "all"},
        })
        for region in ("us-east-1", "us-west-2"):
            self.assertEqual(result[region]["feedback"]["sample_counts"], {"Bounce": 1})
            self.assertTrue(result[region]["feedback"]["partial"])
            self.assertTrue(result[region]["account"]["SendingEnabled"])
            self.assertNotIn("feedback_alarm", result[region])
        self.assertEqual(cloudwatch.get_metric_data.call_count, 2)


if __name__ == "__main__":
    unittest.main()
