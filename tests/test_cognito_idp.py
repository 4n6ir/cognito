import json
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from pathlib import Path
from unittest.mock import Mock, call, patch

os.environ.setdefault(
    "JSII_RUNTIME_PACKAGE_CACHE_ROOT", os.path.expanduser("~/.jsii-package-cache")
)

from aws_cdk import (
    App,
    ArnFormat,
    Environment,
    Tags,
    aws_route53 as route53,
    aws_route53_targets as route53_targets,
)
from aws_cdk.assertions import Match, Template

from cognito.cognito_domain import CognitoDomainStack, CognitoReplicaSesStack
from cognito.cognito_stack import CognitoStack
from cognito.cognito_dashboard import CognitoDashboardStack
from cognito.cognito_idp import (
    CognitoCredentialsStack,
    CognitoIdpStack,
    CognitoManagedLoginStack,
    CognitoReplicaConfigurationStack,
    CognitoReplicaCredentialsParametersStack,
    CognitoReplicaKeyStack,
    CognitoReplicaStack,
)


class DeploymentRoleTest(unittest.TestCase):
    def test_runner_uses_existing_connection_and_workflow_job_webhook(self):
        stack = CognitoStack(
            App(), "Deployment", env=Environment(account="123456789012", region="us-east-2")
        )
        template = Template.from_stack(stack)
        template.resource_count_is("AWS::CodeBuild::Project", 1)
        template.resource_count_is("AWS::CodeBuild::SourceCredential", 0)
        template.has_resource_properties("AWS::CodeBuild::Project", {
            "Name": "cognito",
            "Source": {
                "Type": "GITHUB",
                "Location": "https://github.com/4n6ir/cognito.git",
                "Auth": {
                    "Type": "CODECONNECTIONS",
                    "Resource": {"Ref": "GitHubConnectionArn"},
                },
                "ReportBuildStatus": False,
            },
            "Environment": Match.object_like({
                "Image": "aws/codebuild/standard:7.0",
                "Type": "LINUX_CONTAINER",
                "PrivilegedMode": False,
            }),
            "Triggers": {
                "Webhook": True,
                "FilterGroups": [[{"Type": "EVENT", "Pattern": "WORKFLOW_JOB_QUEUED"}]],
            },
        })
        template.has_resource_properties("AWS::IAM::Role", {
            "AssumeRolePolicyDocument": {
                "Statement": Match.array_with([Match.object_like({
                    "Principal": {"Service": "codebuild.amazonaws.com"},
                })]),
            },
            "Policies": Match.array_with([Match.object_like({
                "PolicyDocument": {
                    "Statement": [{
                        "Effect": "Allow",
                        "Action": [
                            "codeconnections:GetConnection",
                            "codeconnections:GetConnectionToken",
                            "codeconnections:UseConnection",
                        ],
                        "Resource": {"Ref": "GitHubConnectionArn"},
                    }],
                },
            })]),
        })

    def test_role_trusts_immutable_github_repository_identity(self):
        stack = CognitoStack(
            App(), "Deployment", env=Environment(account="123456789012", region="us-east-2")
        )
        roles = Template.from_stack(stack).find_resources("AWS::IAM::Role")
        statements = [
            statement
            for role in roles.values()
            for statement in role["Properties"]["AssumeRolePolicyDocument"]["Statement"]
            if statement["Action"] == "sts:AssumeRoleWithWebIdentity"
        ]
        self.assertEqual(len(statements), 1)
        self.assertEqual(
            statements[0]["Condition"]["StringLike"]["token.actions.githubusercontent.com:sub"],
            "repo:4n6ir@70550522/cognito@1471137286:*",
        )

    def test_risk_reads_can_decrypt_only_through_regional_cognito(self):
        stack = CognitoStack(
            App(), "Deployment", env=Environment(account="123456789012", region="us-east-2")
        )
        policies = Template.from_stack(stack).find_resources("AWS::IAM::Policy")
        statements = [
            statement
            for policy in policies.values()
            for statement in policy["Properties"]["PolicyDocument"]["Statement"]
            if statement["Action"] == "kms:Decrypt"
        ]
        self.assertEqual(len(statements), 2)
        for statement, region in zip(statements, ("us-east-1", "us-west-2")):
            self.assertIn(f":kms:{region}:123456789012:key/mrk-*", json.dumps(statement["Resource"]))
            self.assertIn(
                f"cognito-idp.{region}.",
                json.dumps(statement["Condition"]["StringEquals"]["kms:ViaService"]),
            )
            context = statement["Condition"]["StringLike"][
                "kms:EncryptionContext:aws:cognito-idp:userpool-arn"
            ]
            self.assertEqual(len(context), 2)
            for pool_region, arn in zip(("us-east-1", "us-west-2"), context):
                self.assertIn(f":cognito-idp:{pool_region}:123456789012:userpool/*", json.dumps(arn))


class CognitoClientTest(unittest.TestCase):
    def test_confirmation_grants_only_birthright_groups(self):
        stack = CognitoIdpStack(
            App(), "Birthright",
            ses_identity_arn="arn:aws:ses:us-east-1:123456789012:identity/auth.4n6ir.com",
            ses_configuration_set="test-configuration-set",
            env=Environment(account="123456789012", region="us-east-1"),
        )
        resources = Template.from_stack(stack).to_json()["Resources"]
        groups = {
            resource["Properties"]["GroupName"]
            for resource in resources.values()
            if resource["Type"] == "AWS::Cognito::UserPoolGroup"
        }
        self.assertEqual(groups, {
            "Dashboard", "Agent", "Beta", "Indicator",
            "Identity", "Notification", "Certificate",
        })
        function = next(
            resource for name, resource in resources.items()
            if name.startswith("AssignDashboardBirthright")
            and resource["Type"] == "AWS::Lambda::Function"
        )
        self.assertEqual(function["Properties"]["Runtime"], "python3.15")
        self.assertEqual(function["Properties"]["Architectures"], ["arm64"])
        boto3 = Mock()
        client = boto3.client.return_value
        namespace = {}
        with patch.dict(sys.modules, {"boto3": boto3}):
            exec(function["Properties"]["Code"]["ZipFile"], namespace)
        event = {
            "triggerSource": "PostConfirmation_ConfirmSignUp",
            "userPoolId": "pool-id",
            "userName": "user-id",
        }
        self.assertIs(namespace["handler"](event, None), event)
        self.assertEqual(
            client.admin_add_user_to_group.call_args_list,
            [
                call(UserPoolId="pool-id", Username="user-id", GroupName=group)
                for group in ("Dashboard", "Agent")
            ],
        )
        client.reset_mock()
        reset_event = {**event, "triggerSource": "PostConfirmation_ConfirmForgotPassword"}
        self.assertIs(namespace["handler"](reset_event, None), reset_event)
        client.admin_add_user_to_group.assert_not_called()
        client.admin_add_user_to_group.side_effect = RuntimeError("group update failed")
        with self.assertRaisesRegex(RuntimeError, "group update failed"):
            namespace["handler"](event, None)

    def test_user_pool_requires_mfa_with_totp_and_verified_passkeys(self):
        app = App()
        stack = CognitoIdpStack(
            app,
            "TestIdp",
            ses_identity_arn="arn:aws:ses:us-east-1:123456789012:identity/auth.4n6ir.com",
            ses_configuration_set="test-configuration-set",
            env=Environment(account="123456789012", region="us-east-1"),
        )
        pool = Template.from_stack(stack).to_json()["Resources"]["UserPool"]["Properties"]
        self.assertEqual(
            set(pool["Policies"]["SignInPolicy"]["AllowedFirstAuthFactors"]),
            {"PASSWORD", "WEB_AUTHN"},
        )
        self.assertEqual(pool["MfaConfiguration"], "ON")
        self.assertEqual(pool["EnabledMfas"], ["SOFTWARE_TOKEN_MFA"])
        self.assertEqual(
            pool["WebAuthnFactorConfiguration"], "MULTI_FACTOR_WITH_USER_VERIFICATION"
        )
        self.assertEqual(pool["WebAuthnRelyingPartyID"], "auth.4n6ir.com")
        self.assertEqual(pool["WebAuthnUserVerification"], "required")

    def test_user_pool_has_no_public_app_client(self):
        app = App()
        stack = CognitoIdpStack(
            app,
            "TestIdp",
            ses_identity_arn="arn:aws:ses:us-east-1:123456789012:identity/auth.4n6ir.com",
            ses_configuration_set="test-configuration-set",
            env=Environment(account="123456789012", region="us-east-1"),
        )
        clients = Template.from_stack(stack).find_resources(
            "AWS::Cognito::UserPoolClient"
        )
        self.assertEqual(clients, {})

        resources = Template.from_stack(stack).to_json()["Resources"]
        tracking = resources["UserPoolSessionTracking"]
        self.assertEqual(tracking["Properties"]["UserSessionTracking"], "ENABLED")
        self.assertEqual(tracking["Properties"]["TokenSession"]["MaxPerUser"], 20)

    def test_verification_email_includes_code_and_safety_guidance(self):
        app = App()
        stack = CognitoIdpStack(
            app, "TestIdp",
            ses_identity_arn="arn:aws:ses:us-east-1:123456789012:identity/auth.4n6ir.com",
            ses_configuration_set="test-configuration-set",
            env=Environment(account="123456789012", region="us-east-1"),
        )
        pool = Template.from_stack(stack).to_json()["Resources"]["UserPool"]["Properties"]
        message = pool["VerificationMessageTemplate"]["EmailMessage"]
        class TextContent(HTMLParser):
            def __init__(self):
                super().__init__()
                self.text = []

            def handle_data(self, data):
                self.text.append(data)

        content = TextContent()
        content.feed(message)
        text = " ".join(content.text)
        self.assertEqual(text.count("{####}"), 1)
        self.assertNotIn("verification code", text.lower())
        self.assertIn("Never share", text)
        self.assertIn("didn't request", text)

    def test_confirmation_role_can_use_pool_key_through_cognito(self):
        app = App()
        stack = CognitoIdpStack(
            app, "TestIdp",
            ses_identity_arn="arn:aws:ses:us-east-1:123456789012:identity/auth.4n6ir.com",
            ses_configuration_set="test-configuration-set",
            env=Environment(account="123456789012", region="us-east-1"),
        )
        resources = Template.from_stack(stack).to_json()["Resources"]
        role_id = next(
            name for name, resource in resources.items()
            if name.startswith("AssignDashboardBirthrightServiceRole")
            and resource["Type"] == "AWS::IAM::Role"
        )
        policy = next(
            resource["Properties"] for resource in resources.values()
            if resource["Type"] == "AWS::IAM::Policy"
            and {"Ref": role_id} in resource["Properties"]["Roles"]
        )
        statements = policy["PolicyDocument"]["Statement"]
        decrypt = next(s for s in statements if "kms:Decrypt" in s["Action"])
        self.assertEqual(
            set(decrypt["Action"]),
            {"kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKeyWithoutPlainText"},
        )
        self.assertEqual(decrypt["Resource"], {"Fn::GetAtt": ["UserPoolEncryptionKey", "Arn"]})
        self.assertEqual(
            decrypt["Condition"]["StringEquals"]["kms:ViaService"],
            {"Fn::Join": ["", ["cognito-idp.us-east-1.", {"Ref": "AWS::URLSuffix"}]]},
        )
        self.assertEqual(
            decrypt["Condition"]["StringLike"]["kms:EncryptionContext:aws:cognito-idp:userpool-arn"],
            {"Fn::Join": ["", ["arn:", {"Ref": "AWS::Partition"}, ":cognito-idp:us-east-1:123456789012:userpool/*"]]},
        )
        describe = next(s for s in statements if s["Action"] == "kms:DescribeKey")
        self.assertEqual(describe["Resource"], decrypt["Resource"])
        self.assertEqual(describe["Condition"]["StringEquals"], decrypt["Condition"]["StringEquals"])


class RegistrationWafTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        stack = CognitoIdpStack(
            App(), "Waf",
            ses_identity_arn="arn:aws:ses:us-east-1:123456789012:identity/auth.4n6ir.com",
            ses_configuration_set="test-configuration-set",
            env=Environment(account="123456789012", region="us-east-1"),
        )
        cls.template = Template.from_stack(stack)
        cls.acl = cls.template.to_json()["Resources"]["RegistrationWebAcl"]["Properties"]

    def test_primary_pool_has_scoped_reputation_and_shared_ip_limits(self):
        self.assertEqual(self.acl["Scope"], "REGIONAL")
        self.assertEqual(self.acl["DefaultAction"], {"Allow": {}})
        self.template.has_resource_properties("AWS::WAFv2::WebACLAssociation", {
            "ResourceArn": {"Fn::GetAtt": ["UserPool", "Arn"]},
            "WebACLArn": {"Fn::GetAtt": ["RegistrationWebAcl", "Arn"]},
        })
        reputation, *rate_rules = self.acl["Rules"][:3]
        self.assertEqual(reputation["OverrideAction"], {"None": {}})
        managed = reputation["Statement"]["ManagedRuleGroupStatement"]
        self.assertEqual(managed["Name"], "AWSManagedRulesAmazonIpReputationList")
        self.assertEqual(managed["VendorName"], "AWS")
        scopes = []
        self.assertEqual([rule["Name"] for rule in rate_rules], [
            "SignupRateLimit", "ResendCodeRateLimit",
        ])
        for rule in rate_rules:
            self.assertEqual(rule["Action"], {"Block": {}})
            rate = rule["Statement"]["RateBasedStatement"]
            self.assertEqual(rate["Limit"], 10)
            self.assertEqual(rate["EvaluationWindowSec"], 300)
            self.assertEqual(rate["AggregateKeyType"], "IP")
            self.assertNotIn("CustomKeys", rate)
            self.assertNotIn("ForwardedIPConfig", rate)
            scopes.append(rate["ScopeDownStatement"])
        self.assertEqual(
            managed["ScopeDownStatement"],
            {"OrStatement": {"Statements": [
                statement
                for scope in scopes
                for statement in scope["OrStatement"]["Statements"]
            ]}},
        )

    def test_request_scopes_exclude_page_views_sign_in_and_mfa(self):
        def matches(statement, method, path, operation):
            if "OrStatement" in statement:
                return any(matches(child, method, path, operation)
                           for child in statement["OrStatement"]["Statements"])
            if "AndStatement" in statement:
                return all(matches(child, method, path, operation)
                           for child in statement["AndStatement"]["Statements"])
            byte_match = statement["ByteMatchStatement"]
            self.assertEqual(byte_match["PositionalConstraint"], "EXACTLY")
            field = byte_match["FieldToMatch"]
            if "UriPath" in field:
                value = path
            elif "Method" in field:
                value = method
            else:
                self.assertEqual(field, {
                    "SingleHeader": {"Name": "x-amzn-cognito-operation-name"}
                })
                value = operation
            return value == byte_match["SearchString"]

        scopes = [
            rule["Statement"]["RateBasedStatement"]["ScopeDownStatement"]
            for rule in self.acl["Rules"][1:3]
        ]
        for method, path, operation, expected in (
            ("POST", "/signup", "", (True, False)),
            ("GET", "/signup", "", (False, False)),
            ("GET", "/resendcode", "", (False, True)),
            ("POST", "/resendcode", "", (False, True)),
            ("POST", "/signup/confirm/resend-code", "", (False, True)),
            ("POST", "/", "SignUp", (True, False)),
            ("POST", "/", "ResendConfirmationCode", (False, True)),
            *[("POST", path, "", (False, False)) for path in (
                "/login", "/confirm", "/confirmUser", "/signup/confirm", "/forgotPassword",
                "/confirmforgotPassword", "/mfa", "/mfa/register",
                "/passkeys/add", "/oauth2/token",
            )],
            *[("POST", "/", operation, (False, False)) for operation in (
                "InitiateAuth", "RespondToAuthChallenge", "ConfirmSignUp",
                "ForgotPassword", "AssociateSoftwareToken", "VerifySoftwareToken",
            )],
        ):
            with self.subTest(method=method, path=path, operation=operation):
                self.assertEqual(
                    tuple(matches(scope, method, path, operation) for scope in scopes),
                    expected,
                )

    def test_bot_control_and_signup_captcha(self):
        anonymous, bot, captcha = self.acl["Rules"][3:]
        self.assertEqual(anonymous["Name"], "AnonymousIpList")
        self.assertEqual(anonymous["OverrideAction"], {"Count": {}})
        anonymous_group = anonymous["Statement"]["ManagedRuleGroupStatement"]
        self.assertEqual(anonymous_group["Name"], "AWSManagedRulesAnonymousIpList")
        self.assertEqual(anonymous_group["RuleActionOverrides"], [
            {"Name": "AnonymousIPList", "ActionToUse": {"Count": {}}},
            {"Name": "HostingProviderIPList", "ActionToUse": {"Count": {}}},
        ])
        self.assertEqual(bot["Name"], "BotControl")
        managed = bot["Statement"]["ManagedRuleGroupStatement"]
        self.assertEqual(managed["Name"], "AWSManagedRulesBotControlRuleSet")
        self.assertEqual(managed["ManagedRuleGroupConfigs"], [
            {"AWSManagedRulesBotControlRuleSet": {"InspectionLevel": "COMMON"}},
        ])
        self.assertEqual(managed["RuleActionOverrides"], [
            {"Name": "SignalNonBrowserUserAgent", "ActionToUse": {"Count": {}}},
        ])
        self.assertEqual(
            [s["NotStatement"]["Statement"]["ByteMatchStatement"]["SearchString"]
             for s in managed["ScopeDownStatement"]["AndStatement"]["Statements"]],
            ["AssociateSoftwareToken", "VerifySoftwareToken"],
        )
        self.assertEqual(captcha["Action"], {"Captcha": {}})
        statements = captcha["Statement"]["AndStatement"]["Statements"]
        def matches(statement, method, path, host, accept, operation):
            if "AndStatement" in statement:
                return all(matches(s, method, path, host, accept, operation)
                           for s in statement["AndStatement"]["Statements"])
            if "OrStatement" in statement:
                return any(matches(s, method, path, host, accept, operation)
                           for s in statement["OrStatement"]["Statements"])
            if "NotStatement" in statement:
                return not matches(statement["NotStatement"]["Statement"], method, path, host, accept, operation)
            match = statement["ByteMatchStatement"]
            field = match["FieldToMatch"]
            if "UriPath" in field:
                value = path
            elif "Method" in field:
                value = method
            else:
                value = {"host": host.lower(), "accept": accept.lower(),
                         "x-amzn-cognito-operation-name": operation}[field["SingleHeader"]["Name"]]
            return (match["SearchString"] in value if match["PositionalConstraint"] == "CONTAINS"
                    else match["SearchString"] == value)

        scope = captcha["Statement"]
        for method, path, host, accept, operation, expected in (
            ("GET", "/signup", "auth.4n6ir.com", "text/html", "", True),
            ("GET", "/login", "auth.4n6ir.com", "text/html", "", True),
            ("POST", "/login", "auth.4n6ir.com", "text/html", "", False),
            ("GET", "/login/continue", "auth.4n6ir.com", "text/html", "", False),
            ("POST", "/signup", "auth.4n6ir.com", "application/json", "", False),
            ("GET", "/signup", "auth.4n6ir.com", "application/json", "", False),
            ("POST", "/signup/confirm", "auth.4n6ir.com", "text/html", "", False),
            ("POST", "/signup", "other.example", "text/html", "", False),
            ("POST", "/", "auth.4n6ir.com", "application/json", "SignUp", False),
            ("POST", "/signup", "auth.4n6ir.com", "application/json", "AssociateSoftwareToken", False),
            ("POST", "/signup", "auth.4n6ir.com", "application/json", "VerifySoftwareToken", False),
        ):
            with self.subTest(method=method, path=path, host=host, operation=operation):
                self.assertEqual(matches(scope, method, path, host, accept, operation), expected)
        self.assertEqual(
            {s["NotStatement"]["Statement"]["ByteMatchStatement"]["SearchString"]
             for s in statements if "NotStatement" in s},
            {"AssociateSoftwareToken", "VerifySoftwareToken"},
        )

    def test_logging_keeps_blocked_and_counted_requests_without_sensitive_fields(self):
        logging = next(iter(
            self.template.find_resources("AWS::WAFv2::LoggingConfiguration").values()
        ))["Properties"]
        self.assertEqual(logging["LoggingFilter"], {
            "DefaultBehavior": "DROP",
            "Filters": [{
                "Behavior": "KEEP",
                "Requirement": "MEETS_ANY",
                "Conditions": [
                    {"ActionCondition": {"Action": "BLOCK"}},
                    {"ActionCondition": {"Action": "COUNT"}},
                    {"ActionCondition": {"Action": "CAPTCHA"}},
                ],
            }],
        })
        self.assertEqual(logging["RedactedFields"], [
            {"QueryString": {}},
            *[{"SingleHeader": {"Name": name}}
              for name in ("authorization", "cookie", "referer")],
        ])
        log_groups = self.template.find_resources("AWS::Logs::LogGroup").values()
        self.assertTrue(log_groups)
        self.assertTrue(all(
            log_group["Properties"]["RetentionInDays"] == 400
            for log_group in log_groups
        ))
        for resource in [self.acl, *self.acl["Rules"]]:
            self.assertTrue(resource["VisibilityConfig"]["CloudWatchMetricsEnabled"])
            self.assertFalse(resource["VisibilityConfig"]["SampledRequestsEnabled"])


class UnconfirmedCleanupTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        stack = CognitoIdpStack(
            App(), "Cleanup",
            ses_identity_arn="arn:aws:ses:us-east-1:123456789012:identity/auth.4n6ir.com",
            ses_configuration_set="test-configuration-set",
            env=Environment(account="123456789012", region="us-east-1"),
        )
        cls.resources = Template.from_stack(stack).to_json()["Resources"]
        cls.function_id = next(
            name for name, resource in cls.resources.items()
            if name.startswith("UnconfirmedUserCleanup")
            and resource["Type"] == "AWS::Lambda::Function"
        )
        cls.function = cls.resources[cls.function_id]

    def test_uses_python_315_arm64(self):
        self.assertEqual(self.function["Properties"]["Runtime"], "python3.15")
        self.assertEqual(self.function["Properties"]["Architectures"], ["arm64"])

    def test_log_group_retention_is_thirteen_months(self):
        log_group = next(
            resource for logical_id, resource in self.resources.items()
            if resource["Type"] == "AWS::Logs::LogGroup"
            and logical_id.startswith("UnconfirmedUserCleanupLogs")
        )
        self.assertEqual(log_group["Properties"]["RetentionInDays"], 400)

    def setUp(self):
        self.client = Mock()
        self.client.exceptions.UserNotFoundException = type(
            "UserNotFoundException", (Exception,), {}
        )
        boto3 = Mock()
        boto3.client.return_value = self.client
        self.table = boto3.resource.return_value.Table.return_value
        self.attributes = [
            {"Name": "sub", "Value": "account-sub"},
            {"Name": "email", "Value": "person@example.com"},
        ]
        self.created = datetime(1970, 1, 1, tzinfo=timezone.utc)
        self.client.admin_list_user_auth_events.return_value = {"AuthEvents": []}
        self.client.put_events.return_value = {"FailedEntryCount": 0}
        environment = patch.dict(os.environ, {
            "USER_POOL_ID": "pool-id", "THREAT_TABLE": "threat-table",
        })
        environment.start()
        self.addCleanup(environment.stop)
        namespace = {}
        with patch.dict(sys.modules, {
            "boto3": boto3, "botocore": Mock(), "botocore.config": Mock(),
        }):
            path = Path(__file__).resolve().parent.parent / "lambda_code/unconfirmed_cleanup/index.py"
            exec(compile(path.read_text(), str(path), "exec"), namespace)
        self.handler = namespace["handler"]

    def test_paginates_and_disables_before_deleting_only_unconfirmed_users(self):
        self.client.get_paginator.return_value.paginate.return_value = [
            {"Users": []},
            {"Users": [
                {"Username": "unfinished", "UserStatus": "UNCONFIRMED", "Attributes": self.attributes,
                 "UserCreateDate": self.created},
                {"Username": "confirmed", "UserStatus": "CONFIRMED"},
                {"Username": "password-reset", "UserStatus": "FORCE_CHANGE_PASSWORD"},
            ]},
            {"Users": [
                {"Username": "disabled", "UserStatus": "UNCONFIRMED", "Enabled": False,
                 "Attributes": self.attributes, "UserCreateDate": self.created},
            ]},
        ]
        self.assertEqual(self.handler({}, None), {"deleted": 2})
        self.client.get_paginator.assert_called_once_with("list_users")
        self.client.get_paginator.return_value.paginate.assert_called_once_with(
            UserPoolId="pool-id", Filter='cognito:user_status = "UNCONFIRMED"'
        )
        operations = [
            item for item in self.client.mock_calls
            if item[0] in ("admin_disable_user", "admin_delete_user")
        ]
        self.assertEqual(operations, [
            call.admin_disable_user(UserPoolId="pool-id", Username="unfinished"),
            call.admin_delete_user(UserPoolId="pool-id", Username="unfinished"),
            call.admin_disable_user(UserPoolId="pool-id", Username="disabled"),
            call.admin_delete_user(UserPoolId="pool-id", Username="disabled"),
        ])
        self.assertEqual(self.table.put_item.call_count, 2)

    def test_saves_paginated_signup_evidence_before_deletion(self):
        self.client.get_paginator.return_value.paginate.return_value = [
            {"Users": [{"Username": "unfinished", "UserStatus": "UNCONFIRMED", "Attributes": self.attributes,
                        "UserCreateDate": self.created}]},
        ]
        self.client.admin_list_user_auth_events.side_effect = [
            {"AuthEvents": [
                {"EventType": "SignUp", "EventContextData": {
                    "IpAddress": "192.0.2.1", "DeviceName": "browser",
                }},
            ], "NextToken": "next"},
            {"AuthEvents": [{"EventType": "ResendCode"}]},
        ]
        with patch("time.time_ns", return_value=1000_000_000_000):
            self.assertEqual(self.handler({}, None), {"deleted": 1})
        item = self.table.put_item.call_args.kwargs["Item"]
        self.assertEqual(item["collection"], "all")
        self.assertEqual(item["account_id"], "account-sub")
        self.assertEqual(item["recorded_at"], 1000)
        self.assertEqual(item["recorded_at_ns"], 1000_000_000_000)
        self.assertEqual(item["email"], "person@example.com")
        self.assertEqual(item["expires"], 1000 + 30 * 24 * 60 * 60)
        self.assertEqual(json.loads(item["signup_events"]), [{
            "EventType": "SignUp",
            "EventContextData": {"IpAddress": "192.0.2.1", "DeviceName": "browser"},
        }])
        self.assertEqual(self.client.admin_list_user_auth_events.call_args_list, [
            call(UserPoolId="pool-id", Username="unfinished"),
            call(UserPoolId="pool-id", Username="unfinished", NextToken="next"),
        ])

    def test_evidence_failure_does_not_delete(self):
        self.client.get_paginator.return_value.paginate.return_value = [
            {"Users": [{"Username": "unfinished", "UserStatus": "UNCONFIRMED", "Attributes": self.attributes,
                        "UserCreateDate": self.created}]},
        ]
        self.table.put_item.side_effect = RuntimeError("storage unavailable")
        with self.assertRaisesRegex(RuntimeError, "storage unavailable"):
            self.handler({}, None)
        self.client.admin_disable_user.assert_called_once()
        self.client.admin_delete_user.assert_not_called()

    def test_already_removed_users_do_not_stop_cleanup(self):
        self.client.get_paginator.return_value.paginate.return_value = [
            {"Users": [
                {"Username": username, "UserStatus": "UNCONFIRMED", "Attributes": self.attributes,
                 "UserCreateDate": self.created}
                for username in ("gone-before-disable", "gone-before-delete", "unfinished")
            ]},
        ]
        missing = self.client.exceptions.UserNotFoundException
        self.client.admin_disable_user.side_effect = [missing(), None, None]
        self.client.admin_delete_user.side_effect = [missing(), None]
        self.assertEqual(self.handler({}, None), {"deleted": 1})
        self.assertEqual(self.client.admin_delete_user.call_args_list, [
            call(UserPoolId="pool-id", Username="gone-before-delete"),
            call(UserPoolId="pool-id", Username="unfinished"),
        ])

    def test_unexpected_disable_errors_fail_without_deleting(self):
        self.client.get_paginator.return_value.paginate.return_value = [
            {"Users": [{"Username": "unfinished", "UserStatus": "UNCONFIRMED", "Attributes": self.attributes,
                        "UserCreateDate": self.created}]},
        ]
        self.client.admin_disable_user.side_effect = RuntimeError("access denied")
        with self.assertRaisesRegex(RuntimeError, "access denied"):
            self.handler({}, None)
        self.client.admin_delete_user.assert_not_called()

    def test_unexpected_delete_errors_fail_the_invocation(self):
        self.client.get_paginator.return_value.paginate.return_value = [
            {"Users": [{"Username": "unfinished", "UserStatus": "UNCONFIRMED", "Attributes": self.attributes,
                        "UserCreateDate": self.created}]},
        ]
        self.client.admin_delete_user.side_effect = RuntimeError("service unavailable")
        with self.assertRaisesRegex(RuntimeError, "service unavailable"):
            self.handler({}, None)

    def test_requests_reconciliation_after_cleanup_and_reports_event_failure(self):
        self.client.get_paginator.return_value.paginate.return_value = [{"Users": []}]
        self.assertEqual(self.handler({}, None), {"deleted": 0})
        self.client.put_events.assert_called_once_with(Entries=[{
            "Source": "cognito.unconfirmed-cleanup",
            "DetailType": "Unconfirmed cleanup completed",
            "Detail": "{}",
            "EventBusName": "default",
        }])
        self.client.put_events.return_value = {"FailedEntryCount": 1}
        with self.assertRaisesRegex(RuntimeError, "reconciliation"):
            self.handler({}, None)

    def test_only_cleans_unconfirmed_users_at_least_one_hour_old(self):
        fixed_now = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)

        class FixedDatetime(datetime):
            @classmethod
            def now(cls, tz=None):
                return cls(2026, 12, 31, 12, 0, tzinfo=tz)

        cutoff = fixed_now - timedelta(hours=1)
        users = [
            {"Username": name, "UserStatus": "UNCONFIRMED", "Attributes": self.attributes,
             "UserCreateDate": FixedDatetime.fromtimestamp(created.timestamp(), timezone.utc)}
            for name, created in (
                ("older", cutoff - timedelta(seconds=1)),
                ("exactly-one-hour", cutoff),
                ("too-new", cutoff + timedelta(microseconds=1)),
                ("future", fixed_now + timedelta(seconds=1)),
            )
        ]
        users.extend([
            {"Username": "missing", "UserStatus": "UNCONFIRMED", "Attributes": self.attributes},
            {"Username": "naive", "UserStatus": "UNCONFIRMED", "Attributes": self.attributes,
             "UserCreateDate": FixedDatetime(2020, 1, 1)},
        ])
        self.client.get_paginator.return_value.paginate.return_value = [{"Users": users}]
        with patch.dict(self.handler.__globals__, {"datetime": FixedDatetime}), \
             self.assertLogs(level="WARNING") as logs:
            self.assertEqual(self.handler({}, None), {"deleted": 2})
        self.assertEqual(self.client.admin_disable_user.call_args_list, [
            call(UserPoolId="pool-id", Username="older"),
            call(UserPoolId="pool-id", Username="exactly-one-hour"),
        ])
        self.assertEqual(self.table.put_item.call_count, 2)
        self.assertEqual(len(logs.output), 2)

    def test_primary_schedule_and_permissions_are_scoped_to_the_pool(self):
        properties = self.function["Properties"]
        self.assertEqual(properties["Environment"]["Variables"]["USER_POOL_ID"], {"Ref": "UserPool"})
        self.assertEqual(sum(resource["Type"] == "AWS::DynamoDB::Table" for resource in self.resources.values()), 1)
        table = next(
            resource for resource in self.resources.values()
            if resource["Type"] == "AWS::DynamoDB::Table"
        )
        self.assertEqual(
            table["Properties"]["TimeToLiveSpecification"],
            {"AttributeName": "expires", "Enabled": True},
        )
        self.assertEqual(table["DeletionPolicy"], "Retain")
        self.assertEqual(table["Properties"]["TableName"], "cognito-unconfirmed-signup-evidence-query")
        self.assertEqual(table["Properties"]["KeySchema"], [
            {"AttributeName": "collection", "KeyType": "HASH"},
            {"AttributeName": "account_id", "KeyType": "RANGE"},
        ])
        self.assertEqual(properties["Timeout"], 900)
        self.assertEqual(properties["ReservedConcurrentExecutions"], 1)
        rules = [
            resource for resource in self.resources.values()
            if resource["Type"] == "AWS::Events::Rule"
        ]
        self.assertEqual(len(rules), 1)
        rule = rules[0]["Properties"]
        self.assertEqual(rule["ScheduleExpression"], "cron(0 * * * ? *)")
        self.assertEqual(rule["State"], "ENABLED")
        self.assertEqual(rule["Targets"][0]["Arn"], {"Fn::GetAtt": [self.function_id, "Arn"]})
        role_id = properties["Role"]["Fn::GetAtt"][0]
        statements = next(
            resource["Properties"]["PolicyDocument"]["Statement"]
            for resource in self.resources.values()
            if resource["Type"] == "AWS::IAM::Policy"
            and {"Ref": role_id} in resource["Properties"]["Roles"]
        )
        cognito = next(statement for statement in statements if "cognito-idp:ListUsers" in statement["Action"])
        self.assertEqual(
            set(cognito["Action"]),
            {
                "cognito-idp:ListUsers",
                "cognito-idp:AdminListUserAuthEvents", "cognito-idp:AdminDisableUser",
                "cognito-idp:AdminDeleteUser",
            },
        )
        self.assertEqual(cognito["Resource"], {"Fn::GetAtt": ["UserPool", "Arn"]})
        publish = next(statement for statement in statements if "events:PutEvents" in statement["Action"])
        self.assertIn(":events:us-east-2:123456789012:event-bus/default", json.dumps(publish["Resource"]))
        key_use = next(statement for statement in statements if "kms:Decrypt" in statement["Action"])
        self.assertEqual(key_use["Resource"], {"Fn::GetAtt": ["UserPoolEncryptionKey", "Arn"]})
        self.assertEqual(
            key_use["Condition"]["StringLike"]["kms:EncryptionContext:aws:cognito-idp:userpool-arn"],
            {"Fn::GetAtt": ["UserPool", "Arn"]},
        )
        self.assertIn(
            "cognito-idp.us-east-1.",
            json.dumps(key_use["Condition"]["StringEquals"]["kms:ViaService"]),
        )


class LoggingAndIssuerTest(unittest.TestCase):
    def test_log_destinations_and_replica_issuer(self):
        app = App()
        for key, value in (
            ("Alias", "cognito"),
            ("GitHub", "https://github.com/4n6ir/cognito"),
            ("Org", "4n6ir.com"),
        ):
            Tags.of(app).add(
                key, value, exclude_resource_types=["AWS::Cognito::UserPoolReplica"]
            )
        primary_env = Environment(account="123456789012", region="us-east-1")
        replica_env = Environment(account="123456789012", region="us-west-2")
        primary = CognitoIdpStack(
            app, "Primary",
            ses_identity_arn="arn:aws:ses:us-east-1:123456789012:identity/auth.4n6ir.com",
            ses_configuration_set="test-configuration-set",
            env=primary_env, cross_region_references=True,
        )
        replica_key = CognitoReplicaKeyStack(
            app, "ReplicaKey", primary_encryption_key=primary.encryption_key,
            env=replica_env, cross_region_references=True,
        )
        replica = CognitoReplicaStack(
            app, "Replica", primary_user_pool=primary.user_pool,
            replica_key_stack=replica_key, env=primary_env,
            cross_region_references=True,
        )
        replica_configuration = CognitoReplicaConfigurationStack(
            app, "ReplicaConfiguration", primary_user_pool=primary.user_pool,
            ses_identity_arn="arn:aws:ses:us-west-2:123456789012:identity/auth.4n6ir.com",
            ses_configuration_set="test-configuration-set",
            replica_key_stack=replica_key, replica_registration_stack=replica,
            env=replica_env, cross_region_references=True,
        )
        credentials = CognitoCredentialsStack(
            app, "Credentials", user_pool=primary.user_pool,
            updated_issuer=primary.updated_issuer,
            primary_encryption_key=primary.encryption_key,
            replica_credentials_key=replica_configuration.credentials_key,
            env=primary_env, cross_region_references=True,
        )
        replica_parameters = CognitoReplicaCredentialsParametersStack(
            app, "ReplicaCredentialsParameters",
            credentials=credentials.credentials,
            updated_issuer=primary.updated_issuer,
            replica_credentials_key=replica_configuration.credentials_key,
            env=replica_env, cross_region_references=True,
        )
        dashboard = CognitoDashboardStack(
            app, "Dashboard",
            user_pool=primary.user_pool,
            credentials=credentials.credentials,
            primary_key=primary.encryption_key,
            replica_key=replica_key.replica_key,
            env=Environment(account="123456789012", region="us-east-2"),
            cross_region_references=True,
        )
        dashboard_template = Template.from_stack(dashboard).to_json()
        dashboard_resources = dashboard_template["Resources"]
        dashboard_log_group = next(
            resource for resource in dashboard_resources.values()
            if resource["Type"] == "AWS::Logs::LogGroup"
        )
        self.assertEqual(dashboard_log_group["Properties"]["RetentionInDays"], 400)
        self.assertEqual(sum(resource["Type"] == "AWS::DynamoDB::Table" for resource in dashboard_resources.values()), 1)
        query_table = next(
            resource for resource in dashboard_resources.values()
            if resource["Type"] == "AWS::DynamoDB::Table"
            and resource["Properties"].get("TableName") == "cognito-dashboard-state-query"
        )
        self.assertEqual(query_table["Properties"]["KeySchema"], [
            {"AttributeName": "collection", "KeyType": "HASH"},
            {"AttributeName": "id", "KeyType": "RANGE"},
        ])
        self.assertNotIn("dynamodb:Scan", json.dumps(dashboard_resources))
        cleanup_rule = next(
            resource for resource in dashboard_resources.values()
            if resource["Type"] == "AWS::Events::Rule"
            and resource["Properties"].get("EventPattern", {}).get("source") == ["cognito.unconfirmed-cleanup"]
        )
        self.assertEqual(cleanup_rule["Properties"]["EventPattern"]["detail-type"],
                         ["Unconfirmed cleanup completed"])
        self.assertEqual(json.loads(cleanup_rule["Properties"]["Targets"][0]["Input"]), {"action": "reconcile"})
        group_read_statements = [
            statement
            for resource in dashboard_resources.values()
            if resource["Type"] == "AWS::IAM::Policy"
            for statement in resource["Properties"]["PolicyDocument"]["Statement"]
            if "cognito-idp:ListUsersInGroup" in statement.get("Action", [])
        ]
        self.assertEqual(len(group_read_statements), 2)
        self.assertIn("us-east-1", json.dumps(group_read_statements))
        self.assertIn("us-west-2", json.dumps(group_read_statements))
        self.assertFalse(any(
            resource["Type"] == "AWS::CloudWatch::Alarm"
            for resource in dashboard_resources.values()
        ))
        url = next(resource for resource in dashboard_resources.values()
                   if resource["Type"] == "AWS::Lambda::Url")
        self.assertEqual(url["Properties"]["AuthType"], "AWS_IAM")
        function = next(resource for resource in dashboard_resources.values()
                        if resource["Type"] == "AWS::Lambda::Function"
                        and resource["Properties"].get("Handler") == "index.handler")
        self.assertEqual(function["Properties"]["MemorySize"], 256)
        self.assertEqual(function["Properties"]["Timeout"], 29)
        self.assertNotIn("EphemeralStorage", function["Properties"])
        self.assertEqual(function["Properties"]["ReservedConcurrentExecutions"], 1)
        account_parameter = next(
            name for name, parameter in dashboard_template["Parameters"].items()
            if parameter.get("Default") == "/account/domains"
            and parameter.get("Type") == "AWS::SSM::Parameter::Value<String>"
        )
        distribution_arn = {"Fn::Join": ["", [
            "arn:", {"Ref": "AWS::Partition"}, ":cloudfront::",
            {"Ref": account_parameter}, ":distribution/E191QX8KEQOEJJ",
        ]]}
        permissions = [
            resource["Properties"] for resource in dashboard_resources.values()
            if resource["Type"] == "AWS::Lambda::Permission"
            and resource["Properties"].get("Principal") == "cloudfront.amazonaws.com"
        ]
        self.assertEqual(len(permissions), 2)
        function_id = next(name for name, resource in dashboard_resources.items() if resource is function)
        common = {
            "FunctionName": {"Fn::GetAtt": [function_id, "Arn"]},
            "Principal": "cloudfront.amazonaws.com",
            "SourceArn": distribution_arn,
        }
        self.assertIn({
            **common, "Action": "lambda:InvokeFunctionUrl", "FunctionUrlAuthType": "AWS_IAM",
        }, permissions)
        self.assertIn({
            **common, "Action": "lambda:InvokeFunction", "InvokedViaFunctionUrl": True,
        }, permissions)
        primary_resources = Template.from_stack(primary).to_json()["Resources"]
        primary_risk = primary_resources["UserPoolRiskConfiguration"]["Properties"]
        self.assertEqual(primary_risk["ClientId"], "ALL")
        self.assertEqual(
            primary_risk["CompromisedCredentialsRiskConfiguration"],
            {
                "Actions": {"EventAction": "BLOCK"},
                "EventFilter": ["SIGN_IN", "SIGN_UP", "PASSWORD_CHANGE"],
            },
        )
        takeover = primary_risk["AccountTakeoverRiskConfiguration"]
        self.assertEqual(
            takeover["Actions"],
            {
                "LowAction": {"EventAction": "NO_ACTION", "Notify": False},
                "MediumAction": {"EventAction": "NO_ACTION", "Notify": False},
                "HighAction": {"EventAction": "BLOCK", "Notify": True},
            },
        )
        self.assertEqual(
            takeover["NotifyConfiguration"]["SourceArn"],
            "arn:aws:ses:us-east-1:123456789012:identity/auth.4n6ir.com",
        )
        replica_resources = Template.from_stack(replica_configuration).to_json()["Resources"]
        replica_properties = Template.from_stack(replica).to_json()["Resources"][
            "UserPoolReplica"
        ]["Properties"]
        self.assertEqual(
            replica_properties["UserPoolTagsAtCreate"],
            {
                "Alias": "cognito",
                "Application": "4n6ir",
                "Domain": "4n6ir.com",
                "GitHub": "https://github.com/jblukach/cognito",
                "Purpose": "CentralIdP",
            },
        )
        self.assertEqual(
            replica_resources["UserPoolReplicaConfiguration"]["Properties"]["UserPoolTags"],
            {
                "Alias": "cognito",
                "Application": "4n6ir",
                "GitHub": "https://github.com/4n6ir/cognito",
                "Org": "4n6ir.com",
                "Purpose": "CentralIdP",
            },
        )
        self.assertFalse(any(
            resource["Type"] == "AWS::Cognito::UserPoolRiskConfigurationAttachment"
            for resource in replica_resources.values()
        ))
        risk_resource = next(
            resource for name, resource in replica_resources.items()
            if name.startswith("UserPoolRiskConfiguration")
            and resource["Type"] == "Custom::AWS"
        )
        self.assertIn("UserPoolReplicaConfiguration", risk_resource["DependsOn"])
        properties = risk_resource["Properties"]
        self.assertNotIn("Delete", properties)
        calls = []
        for operation in ("Create", "Update"):
            parts = properties[operation]["Fn::Join"][1]
            call = json.loads("".join(
                part if isinstance(part, str) else "pool-id" for part in parts
            ))
            self.assertEqual(call["service"], "@aws-sdk/client-cognito-identity-provider")
            self.assertEqual(call["action"], "setRiskConfiguration")
            self.assertNotIn("ClientId", call["parameters"])
            calls.append(call)
        self.assertEqual(calls[0], calls[1])
        replica_risk = calls[0]["parameters"]
        self.assertEqual(
            replica_risk["CompromisedCredentialsRiskConfiguration"],
            primary_risk["CompromisedCredentialsRiskConfiguration"],
        )
        replica_takeover = replica_risk["AccountTakeoverRiskConfiguration"]
        self.assertEqual(replica_takeover["Actions"], takeover["Actions"])
        replica_notification = replica_takeover["NotifyConfiguration"].copy()
        self.assertEqual(
            replica_notification.pop("SourceArn"),
            "arn:aws:ses:us-west-2:123456789012:identity/auth.4n6ir.com",
        )
        self.assertEqual(
            replica_notification,
            {key: value for key, value in takeover["NotifyConfiguration"].items()
             if key != "SourceArn"},
        )
        policy = next(
            resource for name, resource in replica_resources.items()
            if name.startswith("UserPoolRiskConfigurationCustomResourcePolicy")
            and resource["Type"] == "AWS::IAM::Policy"
        )["Properties"]["PolicyDocument"]["Statement"]
        decrypt = next(statement for statement in policy if statement["Action"] == "kms:Decrypt")
        self.assertNotEqual(decrypt["Resource"], "*")
        self.assertEqual(
            decrypt["Condition"]["StringEquals"]["kms:ViaService"],
            {"Fn::Join": ["", ["cognito-idp.us-west-2.", {"Ref": "AWS::URLSuffix"}]]},
        )
        self.assertIn(
            "kms:EncryptionContext:aws:cognito-idp:userpool-arn",
            decrypt["Condition"]["StringLike"],
        )
        credential_template = Template.from_stack(credentials).to_json()
        credential_resources = credential_template["Resources"]
        clients = Template.from_stack(credentials).find_resources(
            "AWS::Cognito::UserPoolClient"
        )
        self.assertEqual(
            set(clients), {
                "EdgeAppClient", "AgentAppClient", "BetaAppClient", "IndicatorAppClient",
                "IdentityAppClient", "NotificationAppClient", "CertificateAppClient",
            }
        )
        edge = credential_resources["EdgeAppClient"]["Properties"]
        self.assertEqual(edge["ClientName"], "Dashboard")
        for project, origin in (
            ("Agent", "https://agent.4n6ir.com"),
            ("Beta", "https://beta.4n6ir.com"),
            ("Indicator", "https://ioc.4n6ir.com"),
            ("Identity", "https://iam.4n6ir.com"),
            ("Notification", "https://alert.4n6ir.com"),
            ("Certificate", "https://cert.4n6ir.com"),
        ):
            properties = clients[f"{project}AppClient"]["Properties"]
            self.assertEqual(properties["ClientName"], project)
            self.assertEqual(
                properties["CallbackURLs"], [f"{origin}/callback"]
            )
            self.assertEqual(
                properties["LogoutURLs"], [f"{origin}/"]
            )
            differences = {"ClientName", "CallbackURLs", "LogoutURLs"}
            self.assertEqual(
                {key: value for key, value in properties.items() if key not in differences},
                {key: value for key, value in edge.items() if key not in differences},
            )
            session = credential_resources[f"{project}ClientSession"]["Properties"]
            self.assertEqual(session["ClientId"], {"Ref": f"{project}AppClient"})
            self.assertEqual(session["SSOSession"]["MaxValidityMinutes"], 15)
        self.assertTrue(edge["GenerateSecret"])
        self.assertIn("ALLOW_USER_AUTH", edge["ExplicitAuthFlows"])
        self.assertNotIn("ALLOW_REFRESH_TOKEN_AUTH", edge["ExplicitAuthFlows"])
        self.assertEqual(edge["RefreshTokenRotation"]["Feature"], "ENABLED")
        self.assertEqual(
            edge["CallbackURLs"],
            ["https://4n6ir.com/callback", "https://www.4n6ir.com/callback"],
        )
        self.assertEqual(edge["LogoutURLs"], ["https://4n6ir.com/", "https://www.4n6ir.com/"])
        self.assertEqual(edge["RefreshTokenValidity"], 1)
        self.assertEqual(edge["AccessTokenValidity"], 15)
        self.assertEqual(edge["IdTokenValidity"], 15)
        self.assertEqual(
            credential_resources["EdgeClientSession"]["Properties"]["SSOSession"]["MaxValidityMinutes"],
            15,
        )
        secret = next(
            resource for resource in credential_resources.values()
            if resource["Type"] == "AWS::SecretsManager::Secret"
        )["Properties"]
        self.assertEqual(secret["Name"], "credentials")
        self.assertEqual(secret["ReplicaRegions"][0]["Region"], "us-west-2")
        secret_parts = secret["SecretString"]["Fn::Join"][1]
        client_projects = {
            "EdgeAppClient": "Dashboard",
            "AgentAppClient": "Agent",
            "BetaAppClient": "Beta",
            "IndicatorAppClient": "Indicator",
            "IdentityAppClient": "Identity",
            "NotificationAppClient": "Notification",
            "CertificateAppClient": "Certificate",
        }
        rendered_parts = []
        for part in secret_parts:
            if isinstance(part, str):
                rendered_parts.append(part)
            elif "Ref" in part:
                rendered_parts.append(f"{client_projects[part['Ref']]}-id")
            else:
                client_id, attribute = part["Fn::GetAtt"]
                self.assertEqual(attribute, "ClientSecret")
                rendered_parts.append(f"{client_projects[client_id]}-secret")
        self.assertEqual(
            json.loads("".join(rendered_parts)),
            {
                project: {"CLIENT_ID": f"{project}-id", "CLIENT_SECRET": f"{project}-secret"}
                for project in (
                    "Dashboard", "Agent", "Beta", "Indicator",
                    "Identity", "Notification", "Certificate",
                )
            },
        )
        self.assertIn({"Fn::GetAtt": ["EdgeAppClient", "ClientSecret"]}, secret_parts)
        self.assertNotIn("ClientSecret", json.dumps(credential_template.get("Outputs", {})))
        for stack in (credentials, replica_configuration, replica_parameters):
            Template.from_stack(stack).resource_count_is("AWS::KMS::Key", 0)
            Template.from_stack(stack).resource_count_is("AWS::KMS::ReplicaKey", 0)
        self.assertEqual(
            secret["KmsKeyId"], credentials.resolve(primary.encryption_key.attr_arn)
        )
        self.assertEqual(
            secret["ReplicaRegions"][0]["KmsKeyId"],
            credentials.resolve(replica_key.replica_key.attr_arn),
        )
        self.assertIn(replica_configuration, credentials.dependencies)
        policies = Template.from_stack(credentials).find_resources("AWS::SecretsManager::ResourcePolicy")
        self.assertEqual(len(policies), 1)
        self.assertIn("secretsmanager:GetSecretValue", json.dumps(policies))
        shared_accounts = [
            "/account/domains", "/account/agent", "/account/beta", "/account/ioc",
            "/account/notify", "/account/ctlogs",
        ]
        secret_policy = next(iter(policies.values()))["Properties"]["ResourcePolicy"]
        principals = secret_policy["Statement"][0]["Principal"]["AWS"]
        self.assertEqual(len(principals), 6)
        for account_parameter in shared_accounts:
            parameter_id = next(
                name for name, value in credential_template["Parameters"].items()
                if value.get("Default") == account_parameter
            )
            self.assertIn(json.dumps({"Ref": parameter_id}), json.dumps(principals))
        for stack, region in (
            (credentials, "us-east-1"),
            (replica_parameters, "us-west-2"),
        ):
            template = Template.from_stack(stack).to_json()
            account_parameters = [
                next(
                    name for name, value in template["Parameters"].items()
                    if value.get("Default") == account_parameter
                )
                for account_parameter in shared_accounts
            ]
            parameters = {
                resource["Properties"]["Name"]: (name, resource["Properties"])
                for name, resource in template["Resources"].items()
                if resource["Type"] == "AWS::SSM::Parameter"
            }
            self.assertEqual(
                set(parameters),
                {"/cognito/encrypt", "/cognito/secret", "/cognito/issuer"},
            )
            for _, parameter in parameters.values():
                self.assertEqual(parameter["Tier"], "Advanced")
                self.assertEqual(parameter["Type"], "String")
            self.assertEqual(
                parameters["/cognito/issuer"][1]["Value"],
                stack.resolve(primary.updated_issuer),
            )
            share = next(
                resource for resource in template["Resources"].values()
                if resource["Type"] == "AWS::RAM::ResourceShare"
            )
            self.assertEqual(
                share["Properties"]["Principals"],
                [{"Ref": parameter} for parameter in account_parameters],
            )
            self.assertEqual(set(share["DependsOn"]), {item[0] for item in parameters.values()})
            self.assertEqual(len(share["Properties"]["ResourceArns"]), 3)
            for parameter_id, _ in parameters.values():
                self.assertIn(json.dumps({"Ref": parameter_id}), json.dumps(share["Properties"]["ResourceArns"]))
            self.assertIn(region, json.dumps(share["Properties"]["ResourceArns"]))
        primary_parameters = {
            resource["Properties"]["Name"]: resource["Properties"]["Value"]
            for resource in credential_resources.values()
            if resource["Type"] == "AWS::SSM::Parameter"
        }
        secret_id = next(
            name for name, resource in credential_resources.items()
            if resource["Type"] == "AWS::SecretsManager::Secret"
        )
        self.assertEqual(primary_parameters["/cognito/secret"], {"Ref": secret_id})
        self.assertEqual(
            primary_parameters["/cognito/encrypt"],
            credentials.resolve(primary.encryption_key.attr_arn),
        )
        replica_template = Template.from_stack(replica_parameters).to_json()
        replica_values = {
            resource["Properties"]["Name"]: resource["Properties"]["Value"]
            for resource in replica_template["Resources"].values()
            if resource["Type"] == "AWS::SSM::Parameter"
        }
        replica_secret_value = json.dumps(replica_values["/cognito/secret"])
        self.assertIn(":secretsmanager:us-west-2:", replica_secret_value)
        self.assertIn('"Fn::Select": [6, {"Fn::Split": [":"', replica_secret_value)
        self.assertIn(secret_id, replica_secret_value)
        self.assertEqual(
            replica_values["/cognito/encrypt"],
            replica_parameters.resolve(replica_key.replica_key.attr_arn),
        )
        self.assertIn(credentials, replica_parameters.dependencies)
        self.assertIn(replica_configuration, replica_parameters.dependencies)
        for stack, resource_id, regions in (
            (primary, "UserPoolEncryptionKey", ("us-east-1", "us-west-2")),
            (replica_key, "UserPoolEncryptionKeyReplica", ("us-east-1", "us-west-2")),
        ):
            key = Template.from_stack(stack).to_json()["Resources"][resource_id]
            statements = {
                statement["Sid"]: statement
                for statement in key["Properties"]["KeyPolicy"]["Statement"]
            }
            shared_decrypt = statements["AllowSharedCredentialsDecrypt"]
            self.assertEqual(shared_decrypt["Action"], "kms:Decrypt")
            self.assertEqual(len(shared_decrypt["Principal"]["AWS"]), 6)
            self.assertEqual(
                shared_decrypt["Condition"]["StringEquals"]["kms:ViaService"],
                stack.resolve(f"secretsmanager.{stack.region}.{stack.url_suffix}"),
            )
            context = shared_decrypt["Condition"]["StringLike"][
                "kms:EncryptionContext:SecretARN"
            ]
            self.assertEqual(
                context,
                stack.resolve(stack.format_arn(
                    service="secretsmanager", resource="secret",
                    resource_name="credentials-??????",
                    arn_format=ArnFormat.COLON_RESOURCE_NAME,
                )),
            )
            key_template = Template.from_stack(stack).to_json()
            for account_parameter in shared_accounts:
                parameter_id = next(
                    name for name, value in key_template["Parameters"].items()
                    if value.get("Default") == account_parameter
                )
                self.assertIn(
                    json.dumps({"Ref": parameter_id}),
                    json.dumps(shared_decrypt["Principal"]["AWS"]),
                )
            for region in regions:
                region_suffix = region.replace("-", "")
                for prefix in ("AllowCognitoUserPoolEncryption", "AllowCognitoDescribeKey"):
                    statement = statements[prefix + region_suffix]
                    self.assertEqual(
                        set(statement["Principal"]["Service"]),
                        {"cognito-idp.amazonaws.com", "identitystore.amazonaws.com"},
                    )
                    self.assertIn("aws:SourceAccount", statement["Condition"]["StringEquals"])
                    self.assertIn("aws:SourceArn", statement["Condition"]["ArnLike"])
                contexts = statements["AllowCognitoUserPoolEncryption" + region_suffix][
                    "Condition"
                ]["StringLike"]["kms:EncryptionContext:aws:cognito-idp:userpool-arn"]
                self.assertIn("cognito-idp:us-east-1:123456789012:userpool/*", json.dumps(contexts))
                self.assertIn("cognito-idp:us-west-2:123456789012:userpool/*", json.dumps(contexts))

        for stack, region in (
            (primary, "us-east-1"),
            (replica_configuration, "us-west-2"),
        ):
            template = Template.from_stack(stack).to_json()
            resources = template["Resources"]
            log_group_id = next(
                name for name, resource in resources.items()
                if resource["Type"] == "AWS::Logs::LogGroup"
                and name.startswith("UserPoolSecurityLogs")
            )
            self.assertEqual(
                resources[log_group_id]["Properties"]["RetentionInDays"],
                400,
            )
            delivery = next(
                resource for resource in resources.values()
                if resource["Type"] == "AWS::Cognito::LogDeliveryConfiguration"
            )
            expected_arn = {
                "Fn::Join": [
                    "",
                    [
                        "arn:",
                        {"Ref": "AWS::Partition"},
                        f":logs:{region}:123456789012:log-group:",
                        {"Ref": log_group_id},
                    ],
                ]
            }
            configs = delivery["Properties"]["LogConfigurations"]
            self.assertEqual(
                {config["EventSource"] for config in configs},
                {"userAuthEvents", "userNotification"},
            )
            for config in configs:
                self.assertEqual(
                    config["CloudWatchLogsConfiguration"]["LogGroupArn"],
                    expected_arn,
                )

        primary_email = Template.from_stack(primary).to_json()["Resources"]["UserPool"][
            "Properties"
        ]["EmailConfiguration"]
        replica_email = Template.from_stack(replica_configuration).to_json()["Resources"][
            "UserPoolReplicaConfiguration"
        ]["Properties"]["EmailConfiguration"]
        for config in (primary_email, replica_email):
            self.assertEqual(config["ConfigurationSet"], "test-configuration-set")
            self.assertEqual(config["ReplyToEmailAddress"], "hello@4n6ir.com")
            self.assertEqual(config["From"], "no-reply@auth.4n6ir.com")

        issuer = Template.from_stack(replica_configuration).to_json()["Outputs"][
            "ReplicaUpdatedIssuer"
        ]["Value"]
        self.assertIn(
            "https://issuer-cognito-idp.us-east-1.amazonaws.com/", json.dumps(issuer)
        )
        self.assertNotIn("us-west-2", json.dumps(issuer))
        self.assertEqual(
            issuer,
            replica_configuration.resolve(primary.updated_issuer),
        )
        self.assertEqual(
            Template.from_stack(primary).to_json()["Outputs"]["UpdatedIssuer"]["Value"],
            {
                "Fn::Join": [
                    "",
                    [
                        "https://issuer-cognito-idp.us-east-1.amazonaws.com/",
                        {"Ref": "UserPool"},
                    ],
                ]
            },
        )


class ManagedLoginFailoverTest(unittest.TestCase):
    def test_health_check_uses_primary_prefix_login(self):
        app = App()
        primary_env = Environment(account="123456789012", region="us-east-1")
        replica_env = Environment(account="123456789012", region="us-west-2")
        zone = route53.HostedZone.from_hosted_zone_attributes(
            app, "AuthZone", hosted_zone_id="ZEXAMPLE", zone_name="auth.4n6ir.com"
        )
        idp = CognitoIdpStack(
            app, "TestIdp",
            ses_identity_arn="arn:aws:ses:us-east-1:123456789012:identity/auth.4n6ir.com",
            ses_configuration_set="test-configuration-set",
            env=primary_env,
            cross_region_references=True,
        )
        replica_key = CognitoReplicaKeyStack(
            app, "TestReplicaKey",
            primary_encryption_key=idp.encryption_key, env=replica_env,
            cross_region_references=True,
        )
        replica = CognitoReplicaStack(
            app, "TestReplica", primary_user_pool=idp.user_pool,
            replica_key_stack=replica_key, env=primary_env,
            cross_region_references=True,
        )
        replica_configuration = CognitoReplicaConfigurationStack(
            app, "TestReplicaConfiguration", primary_user_pool=idp.user_pool,
            ses_identity_arn="arn:aws:ses:us-west-2:123456789012:identity/auth.4n6ir.com",
            ses_configuration_set="test-configuration-set",
            replica_key_stack=replica_key, replica_registration_stack=replica,
            env=replica_env, cross_region_references=True,
        )
        credentials = CognitoCredentialsStack(
            app, "TestCredentials", user_pool=idp.user_pool,
            updated_issuer=idp.updated_issuer,
            primary_encryption_key=idp.encryption_key,
            replica_credentials_key=replica_configuration.credentials_key,
            env=primary_env, cross_region_references=True,
        )
        stack = CognitoManagedLoginStack(
            app,
            "TestLogin",
            hosted_zone=zone,
            user_pool=idp.user_pool,
            edge_client=credentials.edge_client,
            agent_client=credentials.agent_client,
            beta_client=credentials.beta_client,
            indicator_client=credentials.indicator_client,
            identity_client=credentials.identity_client,
            notification_client=credentials.notification_client,
            certificate_client=credentials.certificate_client,
            replica_configuration_stack=replica_configuration,
            env=primary_env,
            cross_region_references=True,
        )
        template = Template.from_stack(stack).to_json()
        resources = template["Resources"]
        prefix = resources["PrimaryHealthCheckDomain"]
        self.assertEqual(prefix["Properties"]["ManagedLoginVersion"], 2)
        self.assertNotIn("Routing", prefix["Properties"])
        self.assertNotIn("CustomDomainConfig", prefix["Properties"])
        health_checks = {
            key: value
            for key, value in resources.items()
            if value["Type"] == "AWS::Route53::HealthCheck"
        }
        self.assertEqual(len(health_checks), 1)
        health_id, health_check = next(iter(health_checks.items()))
        config = health_check["Properties"]["HealthCheckConfig"]
        self.assertEqual(config["Type"], "HTTPS")
        self.assertEqual(config["RequestInterval"], 30)
        self.assertEqual(config["FailureThreshold"], 3)
        self.assertTrue(config["EnableSNI"])
        self.assertEqual(
            template["Outputs"]["FailoverHealthCheckId"]["Value"],
            {"Ref": health_id},
        )
        self.assertIn(
            "PrimaryHealthCheckDomain",
            json.dumps(config["FullyQualifiedDomainName"]),
        )
        self.assertIn(
            ".amazoncognito.com", json.dumps(config["FullyQualifiedDomainName"])
        )
        self.assertIn(
            "/login?response_type=code&client_id=", json.dumps(config["ResourcePath"])
        )
        self.assertIn("EdgeAppClient", json.dumps(config["ResourcePath"]))
        self.assertIn(
            "redirect_uri=https%3A%2F%2F4n6ir.com%2Fcallback",
            json.dumps(config["ResourcePath"]),
        )
        self.assertIn("EdgeManagedLoginBranding", health_check["DependsOn"])
        self.assertEqual(
            resources["ManagedLoginDomain"]["Properties"]["Routing"]["Failover"],
            {
                "PrimaryRoute53HealthCheckId": {"Ref": health_id},
                "SecondaryRegion": "us-west-2",
            },
        )
        self.assertEqual(
            resources["ManagedLoginDomain"]["Properties"]["CustomDomainConfig"]["SecurityPolicy"],
            "TLS_V1_3_2025",
        )
        branding = resources["EdgeManagedLoginBranding"]
        self.assertIn("EdgeAppClient", json.dumps(branding["Properties"]["ClientId"]))
        self.assertEqual(
            {
                key
                for key, resource in resources.items()
                if resource["Type"] == "AWS::Cognito::ManagedLoginBranding"
            },
            {
                "EdgeManagedLoginBranding", "AgentManagedLoginBranding",
                "BetaManagedLoginBranding", "IndicatorManagedLoginBranding",
                "IdentityManagedLoginBranding", "NotificationManagedLoginBranding",
                "CertificateManagedLoginBranding",
            },
        )
        for project, client in (
            ("Agent", credentials.agent_client), ("Beta", credentials.beta_client),
            ("Indicator", credentials.indicator_client),
            ("Identity", credentials.identity_client),
            ("Notification", credentials.notification_client),
            ("Certificate", credentials.certificate_client),
        ):
            project_branding = resources[f"{project}ManagedLoginBranding"]
            self.assertEqual(
                project_branding["Properties"]["ClientId"],
                stack.resolve(client.ref),
            )
            self.assertEqual(
                project_branding["Properties"]["Settings"],
                branding["Properties"]["Settings"],
            )
            self.assertFalse(project_branding["Properties"]["UseCognitoProvidedValues"])
        components = branding["Properties"]["Settings"][
            "components"
        ]
        self.assertFalse(components["pageBackground"]["image"]["enabled"])
        self.assertEqual(components["pageBackground"]["lightMode"]["color"], "bdefcaff")
        self.assertEqual(
            components["pageHeader"]["lightMode"]["background"]["color"], "ffffffff"
        )
        self.assertEqual(
            components["primaryButton"]["lightMode"],
            {
                "active": {"backgroundColor": "033160ff", "textColor": "ffffffff"},
                "defaults": {"backgroundColor": "0972d3ff", "textColor": "ffffffff"},
                "hover": {"backgroundColor": "033160ff", "textColor": "ffffffff"},
            },
        )
        self.assertEqual(
            branding["Properties"]["Settings"]["componentClasses"]["focusState"]["lightMode"],
            {"borderColor": "0972d3ff"},
        )
        self.assertEqual(components["form"]["lightMode"]["borderColor"], "bdefcaff")
        for record_type in ("A", "AAAA"):
            record = resources[f"ManagedLogin{record_type}Record"]["Properties"]
            self.assertEqual(record["Type"], record_type)
            self.assertEqual(
                record["AliasTarget"],
                {
                    "DNSName": {"Fn::GetAtt": ["ManagedLoginDomain", "CloudFrontDistribution"]},
                    "HostedZoneId": stack.resolve(
                        route53_targets.CloudFrontTarget.get_hosted_zone_id(stack)
                    ),
                    "EvaluateTargetHealth": False,
                },
            )


class SesDomainTest(unittest.TestCase):
    def test_domain_stack_contains_both_regions_dkim_records(self):
        app = App()
        replica = CognitoReplicaSesStack(
            app, "ReplicaSes",
            env=Environment(account="123456789012", region="us-west-2"),
            cross_region_references=True,
        )
        domain = CognitoDomainStack(
            app, "Domain", replica_identity=replica.identity,
            env=Environment(account="123456789012", region="us-east-1"),
            cross_region_references=True,
        )
        idp = CognitoIdpStack(
            app, "Idp", ses_identity_arn=domain.primary_identity_arn,
            ses_configuration_set=domain.configuration_set_name,
            env=Environment(account="123456789012", region="us-east-1"),
            cross_region_references=True,
        )
        domain_resources = Template.from_stack(domain).to_json()["Resources"]
        replica_resources = Template.from_stack(replica).to_json()["Resources"]
        self.assertEqual(
            domain_resources["UserPoolSesIdentity"]["Properties"]["EmailIdentity"],
            "auth.4n6ir.com",
        )
        self.assertEqual(
            replica_resources["UserPoolSesIdentity"]["Properties"]["EmailIdentity"],
            "auth.4n6ir.com",
        )
        self.assertIn(replica, domain.dependencies)
        for region in ("Primary", "Replica"):
            for index in range(1, 4):
                record = domain_resources[f"Ses{region}DkimRecord{index}"]["Properties"]
                self.assertEqual(record["Type"], "CNAME")
                self.assertEqual(record["HostedZoneId"], {"Ref": "hostzone2271E7B7"})
                self.assertIn(f"DkimDNSTokenName{index}", json.dumps(record["Name"]))
                self.assertIn(
                    f"DkimDNSTokenValue{index}",
                    json.dumps(record["ResourceRecords"]),
                )
        idp_resources = Template.from_stack(idp).to_json()["Resources"]
        self.assertIn(domain, idp.dependencies)
        self.assertFalse(any(
            resource["Type"] == "AWS::SES::EmailIdentity"
            for resource in idp_resources.values()
        ))
        self.assertIn(
            "UserPoolSesIdentity",
            json.dumps(idp_resources["UserPool"]["Properties"]["EmailConfiguration"]),
        )

    def test_ses_feedback_is_queued_and_stored_in_both_regions(self):
        app = App()
        replica = CognitoReplicaSesStack(
            app, "ReplicaSes",
            env=Environment(account="123456789012", region="us-west-2"),
            cross_region_references=True,
        )
        domain = CognitoDomainStack(
            app, "Domain", replica_identity=replica.identity,
            env=Environment(account="123456789012", region="us-east-1"),
            cross_region_references=True,
        )
        for stack in (domain, replica):
            resources = Template.from_stack(stack).to_json()["Resources"]
            log_groups = [
                resource for resource in resources.values()
                if resource["Type"] == "AWS::Logs::LogGroup"
            ]
            self.assertTrue(log_groups)
            self.assertTrue(all(
                log_group["Properties"]["RetentionInDays"] == 400
                for log_group in log_groups
            ))
            self.assertFalse(any(
                resource["Type"] == "AWS::CloudWatch::Alarm"
                for resource in resources.values()
            ))
            self.assertEqual(
                resources["SesConfigurationSet"]["Properties"]["SuppressionOptions"],
                {
                    "ValidationOptions": {
                        "ConditionThreshold": {
                            "ConditionThresholdEnabled": "ENABLED",
                            "OverallConfidenceThreshold": {
                                "ConfidenceVerdictThreshold": "MANAGED",
                            },
                        },
                    },
                },
            )
            identity = resources["UserPoolSesIdentity"]
            self.assertEqual(
                identity["Properties"]["ConfigurationSetAttributes"]["ConfigurationSetName"],
                {"Ref": "SesConfigurationSet"},
            )
            self.assertFalse(
                identity["Properties"]["FeedbackAttributes"]["EmailForwardingEnabled"]
            )
            self.assertIn("SesFeedbackEventBridgeDestination", identity["DependsOn"])
            destination = resources["SesFeedbackEventBridgeDestination"]
            self.assertEqual(
                destination["Properties"]["ConfigurationSetName"],
                {"Ref": "SesConfigurationSet"},
            )
            event = destination["Properties"]["EventDestination"]
            self.assertTrue(event["Enabled"])
            self.assertEqual(event["MatchingEventTypes"], [
                "BOUNCE", "COMPLAINT", "REJECT", "DELIVERY_DELAY",
            ])
            self.assertIn("EventBridgeDestination", event)
            self.assertNotIn("SnsDestination", event)
            self.assertFalse(any(
                resource["Type"] in ("AWS::SNS::Topic", "AWS::SNS::Subscription")
                for resource in resources.values()
            ))
            rule = next(
                resource["Properties"] for resource in resources.values()
                if resource["Type"] == "AWS::Events::Rule"
            )
            self.assertEqual(rule["EventPattern"]["source"], ["aws.ses"])
            self.assertEqual(
                rule["EventPattern"]["detail"]["mail"]["tags"]["ses:configuration-set"],
                [{"Ref": "SesConfigurationSet"}],
            )
            self.assertIn("DeadLetterConfig", rule["Targets"][0])
            table = next(
                resource for resource in resources.values()
                if resource["Type"] == "AWS::DynamoDB::Table"
            )
            self.assertEqual(sum(resource["Type"] == "AWS::DynamoDB::Table" for resource in resources.values()), 1)
            self.assertEqual(table["Properties"]["TableName"], "cognito-ses-feedback-query")
            self.assertEqual(table["Properties"]["KeySchema"], [
                {"AttributeName": "collection", "KeyType": "HASH"},
                {"AttributeName": "event_id", "KeyType": "RANGE"},
            ])
            self.assertEqual(table["Properties"]["TimeToLiveSpecification"], {
                "AttributeName": "expires", "Enabled": True,
            })
            self.assertEqual(table["DeletionPolicy"], "Retain")


class SesFeedbackWorkerTest(unittest.TestCase):
    def setUp(self):
        boto3 = Mock()
        self.table = boto3.resource.return_value.Table.return_value
        environment = patch.dict(os.environ, {"FEEDBACK_TABLE": "feedback"})
        environment.start()
        self.addCleanup(environment.stop)
        path = Path(__file__).resolve().parent.parent / "lambda_code/ses_feedback/index.py"
        namespace = {}
        with patch.dict(sys.modules, {"boto3": boto3}):
            exec(compile(path.read_text(), str(path), "exec"), namespace)
        self.handler = namespace["handler"]

    def test_records_bounce_with_bounded_retention(self):
        message = {
            "id": "event-id", "time": "2026-01-01T00:00:00Z", "region": "us-east-1",
            "detail": {
                "eventType": "Bounce",
                "mail": {"messageId": "message-id"},
                "bounce": {
                    "bounceType": "Permanent", "bounceSubType": "General",
                    "bouncedRecipients": [{"emailAddress": "person@example.com"}],
                },
            },
        }
        self.handler({"Records": [{"body": json.dumps(message)}]}, None)
        item = self.table.put_item.call_args.kwargs["Item"]
        self.assertEqual(item["collection"], "all")
        self.assertEqual(item["event_id"], "event-id")
        self.assertEqual(item["recipients"], ["person@example.com"])
        self.assertEqual(item["subtype"], "Permanent/General")
        self.assertEqual(item["expires"], 1767225600 + 90 * 24 * 60 * 60)

    def test_failed_write_fails_batch(self):
        self.table.put_item.side_effect = RuntimeError("unavailable")
        message = {
            "id": "id", "time": "2026-01-01T00:00:00Z", "region": "us-west-2",
            "detail": {
                "eventType": "Complaint", "mail": {"messageId": "id"},
                "complaint": {"complainedRecipients": [{"emailAddress": "a@example.com"}]},
            },
        }
        with self.assertRaisesRegex(RuntimeError, "unavailable"):
            self.handler({"Records": [{"body": json.dumps(message)}]}, None)


if __name__ == "__main__":
    unittest.main()
