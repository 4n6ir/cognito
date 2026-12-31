from pathlib import Path

from aws_cdk import (
    ArnFormat,
    CfnOutput,
    Duration,
    Fn,
    RemovalPolicy,
    Stack,
    aws_cognito as cognito,
    aws_dynamodb as dynamodb,
    aws_events as events,
    aws_events_targets as targets,
    aws_iam as iam,
    aws_kms as kms,
    aws_lambda as lambda_,
    aws_logs as logs,
    aws_secretsmanager as secrets,
    aws_ssm as ssm,
)
from constructs import Construct


class CognitoDashboardStack(Stack):
    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        user_pool: cognito.CfnUserPool,
        credentials: secrets.ISecret,
        primary_key: kms.CfnKey,
        replica_key: kms.CfnReplicaKey,
        **kwargs,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)

        query_state = dynamodb.Table(
            self, "DashboardStateQuery",
            table_name="cognito-dashboard-state-query",
            partition_key=dynamodb.Attribute(name="collection", type=dynamodb.AttributeType.STRING),
            sort_key=dynamodb.Attribute(name="id", type=dynamodb.AttributeType.STRING),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            time_to_live_attribute="expires",
            removal_policy=RemovalPolicy.RETAIN,
        )
        CfnOutput(self, "DashboardStateQueryTable", value=query_state.table_name)
        replica_secret = self.format_arn(
            service="secretsmanager", region="us-west-2", resource="secret",
            resource_name=Fn.select(6, Fn.split(":", credentials.secret_arn)),
            arn_format=ArnFormat.COLON_RESOURCE_NAME,
        )
        function = lambda_.Function(
            self, "Dashboard",
            runtime=lambda_.Runtime.PYTHON_3_15,
            architecture=lambda_.Architecture.ARM_64,
            handler="index.handler",
            memory_size=256,
            timeout=Duration.seconds(29),
            reserved_concurrent_executions=1,
            code=lambda_.Code.from_asset(
                str(Path(__file__).resolve().parent.parent / "lambda_code" / "dashboard")
            ),
            environment={
                "USER_POOL_ID": user_pool.ref,
                "STATE_TABLE": query_state.table_name,
                "THREAT_TABLE": "cognito-unconfirmed-signup-evidence-query",
                "FEEDBACK_TABLE": "cognito-ses-feedback-query",
                "PRIMARY_SECRET": credentials.secret_arn,
                "REPLICA_SECRET": replica_secret,
            },
            log_group=logs.LogGroup(
                self, "DashboardLogs",
                retention=logs.RetentionDays.THIRTEEN_MONTHS,
                removal_policy=RemovalPolicy.RETAIN,
            ),
        )
        function.add_to_role_policy(iam.PolicyStatement(
            actions=["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem",
                     "dynamodb:DeleteItem", "dynamodb:Query"],
            resources=[query_state.table_arn],
        ))
        function.add_to_role_policy(iam.PolicyStatement(
            actions=["secretsmanager:GetSecretValue"],
            resources=[credentials.secret_arn, replica_secret],
        ))
        function.add_to_role_policy(iam.PolicyStatement(
            actions=["ses:GetAccount", "cloudwatch:GetMetricData"],
            resources=["*"],
        ))
        for region, key, secret_arn in (
            ("us-east-1", primary_key, credentials.secret_arn),
            ("us-west-2", replica_key, replica_secret),
        ):
            pool_arn = self.format_arn(
                service="cognito-idp", region=region, resource="userpool",
                resource_name=user_pool.ref, arn_format=ArnFormat.SLASH_RESOURCE_NAME,
            )
            function.add_to_role_policy(iam.PolicyStatement(
                actions=["cognito-idp:ListUsers", "cognito-idp:ListUsersInGroup",
                         "cognito-idp:AdminGetUser", "cognito-idp:AdminListGroupsForUser",
                         "cognito-idp:AdminListUserAuthEvents", "cognito-idp:DescribeRiskConfiguration"],
                resources=[pool_arn],
            ))
            function.add_to_role_policy(iam.PolicyStatement(
                actions=["kms:Decrypt"], resources=[key.attr_arn],
                conditions={"StringEquals": {
                    "kms:ViaService": f"secretsmanager.{region}.{self.url_suffix}",
                    "kms:EncryptionContext:SecretARN": secret_arn,
                }},
            ))
            function.add_to_role_policy(iam.PolicyStatement(
                actions=["kms:Decrypt", "kms:Encrypt", "kms:ReEncrypt*",
                         "kms:GenerateDataKeyWithoutPlainText"],
                resources=[key.attr_arn],
                conditions={
                    "StringEquals": {"kms:ViaService": f"cognito-idp.{region}.{self.url_suffix}"},
                    "StringLike": {"kms:EncryptionContext:aws:cognito-idp:userpool-arn": [
                        self.format_arn(
                            service="cognito-idp", region=pool_region, resource="userpool",
                            resource_name=user_pool.ref, arn_format=ArnFormat.SLASH_RESOURCE_NAME,
                        )
                        for pool_region in ("us-east-1", "us-west-2")
                    ]},
                },
            ))
            function.add_to_role_policy(iam.PolicyStatement(
                actions=["kms:DescribeKey"], resources=[key.attr_arn],
                conditions={"StringEquals": {"kms:ViaService": f"cognito-idp.{region}.{self.url_suffix}"}},
            ))
            function.add_to_role_policy(iam.PolicyStatement(
                actions=["dynamodb:Query"],
                resources=[self.format_arn(
                    service="dynamodb", region=region, resource="table",
                    resource_name="cognito-ses-feedback-query", arn_format=ArnFormat.SLASH_RESOURCE_NAME,
                )],
            ))
        primary_pool_arn = self.format_arn(
            service="cognito-idp", region="us-east-1", resource="userpool",
            resource_name=user_pool.ref, arn_format=ArnFormat.SLASH_RESOURCE_NAME,
        )
        function.add_to_role_policy(iam.PolicyStatement(
            actions=["cognito-idp:AdminAddUserToGroup", "cognito-idp:AdminRemoveUserFromGroup",
                     "cognito-idp:SetRiskConfiguration"],
            resources=[primary_pool_arn],
        ))
        function.add_to_role_policy(iam.PolicyStatement(
            actions=["dynamodb:Query"],
            resources=[self.format_arn(
                service="dynamodb", region="us-east-1", resource="table",
                resource_name="cognito-unconfirmed-signup-evidence-query", arn_format=ArnFormat.SLASH_RESOURCE_NAME,
            )],
        ))
        url = lambda_.CfnUrl(self, "Url", target_function_arn=function.function_arn, auth_type="AWS_IAM")
        domains_account = ssm.StringParameter.value_for_string_parameter(self, "/account/domains")
        distribution_arn = self.format_arn(
            service="cloudfront", region="", account=domains_account,
            resource="distribution", resource_name="E191QX8KEQOEJJ",
            arn_format=ArnFormat.SLASH_RESOURCE_NAME,
        )
        lambda_.CfnPermission(
            self, "CloudFrontUrlPermission",
            action="lambda:InvokeFunctionUrl", function_name=function.function_arn,
            principal="cloudfront.amazonaws.com", source_arn=distribution_arn,
            function_url_auth_type="AWS_IAM",
        )
        lambda_.CfnPermission(
            self, "CloudFrontInvokePermission",
            action="lambda:InvokeFunction", function_name=function.function_arn,
            principal="cloudfront.amazonaws.com", source_arn=distribution_arn,
            invoked_via_function_url=True,
        )
        CfnOutput(self, "FunctionUrl", value=url.attr_function_url)
        CfnOutput(self, "FunctionArn", value=function.function_arn)
        events.Rule(
            self, "ReconcileIpBlocks",
            schedule=events.Schedule.rate(Duration.hours(1)),
            targets=[targets.LambdaFunction(
                function, event=events.RuleTargetInput.from_object({"action": "reconcile"}),
            )],
        )
        events.Rule(
            self, "ReconcileAfterCleanup",
            event_pattern=events.EventPattern(
                source=["cognito.unconfirmed-cleanup"],
                detail_type=["Unconfirmed cleanup completed"],
            ),
            targets=[targets.LambdaFunction(
                function, event=events.RuleTargetInput.from_object({"action": "reconcile"}),
            )],
        )
