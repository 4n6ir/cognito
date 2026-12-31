from pathlib import Path

from aws_cdk import (
    CfnOutput,
    Duration,
    RemovalPolicy,
    Stack,
    aws_dynamodb as _dynamodb,
    aws_events as _events,
    aws_events_targets as _event_targets,
    aws_iam as _iam,
    aws_lambda as _lambda,
    aws_lambda_event_sources as _event_sources,
    aws_logs as _logs,
    aws_route53 as _route53,
    aws_ses as _ses,
    aws_sqs as _sqs,
)

from constructs import Construct

AUTH_DOMAIN = "auth.4n6ir.com"
EMAIL_REPLY_TO_ADDRESS = "hello@4n6ir.com"


def _create_ses_identity(scope: Stack) -> tuple[_ses.CfnEmailIdentity, str]:
    configuration_set = _ses.CfnConfigurationSet(
        scope,
        "SesConfigurationSet",
        suppression_options=_ses.CfnConfigurationSet.SuppressionOptionsProperty(
            validation_options=_ses.CfnConfigurationSet.ValidationOptionsProperty(
                condition_threshold=_ses.CfnConfigurationSet.ConditionThresholdProperty(
                    condition_threshold_enabled="ENABLED",
                    overall_confidence_threshold=_ses.CfnConfigurationSet.OverallConfidenceThresholdProperty(
                        confidence_verdict_threshold="MANAGED"
                    ),
                ),
            ),
        ),
    )
    query_table = _dynamodb.Table(
        scope, "SesFeedbackQuery",
        table_name="cognito-ses-feedback-query",
        partition_key=_dynamodb.Attribute(name="collection", type=_dynamodb.AttributeType.STRING),
        sort_key=_dynamodb.Attribute(name="event_id", type=_dynamodb.AttributeType.STRING),
        billing_mode=_dynamodb.BillingMode.PAY_PER_REQUEST,
        time_to_live_attribute="expires",
        removal_policy=RemovalPolicy.RETAIN,
    )
    CfnOutput(scope, "SesFeedbackTable", value=query_table.table_name)
    dead_letter_queue = _sqs.Queue(
        scope, "SesFeedbackDeadLetterQueue",
        retention_period=Duration.days(14),
        encryption=_sqs.QueueEncryption.SQS_MANAGED,
    )
    CfnOutput(scope, "SesFeedbackDeadLetterQueueUrl", value=dead_letter_queue.queue_url)
    queue = _sqs.Queue(
        scope, "SesFeedbackQueue",
        retention_period=Duration.days(14),
        visibility_timeout=Duration.minutes(3),
        encryption=_sqs.QueueEncryption.SQS_MANAGED,
        dead_letter_queue=_sqs.DeadLetterQueue(queue=dead_letter_queue, max_receive_count=5),
    )
    worker = _lambda.Function(
        scope, "SesFeedbackWorker",
        runtime=_lambda.Runtime.PYTHON_3_15,
        architecture=_lambda.Architecture.ARM_64,
        handler="index.handler",
        timeout=Duration.seconds(30),
        code=_lambda.Code.from_asset(
            str(Path(__file__).resolve().parent.parent / "lambda_code" / "ses_feedback")
        ),
        environment={"FEEDBACK_TABLE": query_table.table_name},
        log_group=_logs.LogGroup(
            scope, "SesFeedbackLogs",
            retention=_logs.RetentionDays.THIRTEEN_MONTHS,
            removal_policy=RemovalPolicy.RETAIN,
        ),
    )
    query_table.grant_write_data(worker)
    worker.add_event_source(_event_sources.SqsEventSource(queue, batch_size=1))
    rule = _events.Rule(
        scope, "SesFeedbackRule",
        event_pattern=_events.EventPattern(
            source=["aws.ses"],
            detail_type=["Email Bounced", "Email Complaint Received", "Email Rejected", "Email Delivery Delayed"],
            detail={"mail": {"tags": {"ses:configuration-set": [configuration_set.ref]}}},
        ),
        targets=[_event_targets.SqsQueue(queue, dead_letter_queue=dead_letter_queue)],
    )
    destination = _ses.CfnConfigurationSetEventDestination(
        scope,
        "SesFeedbackEventBridgeDestination",
        configuration_set_name=configuration_set.ref,
        event_destination=_ses.CfnConfigurationSetEventDestination.EventDestinationProperty(
            name="FeedbackEvents",
            enabled=True,
            matching_event_types=["BOUNCE", "COMPLAINT", "REJECT", "DELIVERY_DELAY"],
            event_bridge_destination=_ses.CfnConfigurationSetEventDestination.EventBridgeDestinationProperty(
                event_bus_arn=scope.format_arn(service="events", resource="event-bus", resource_name="default"),
            ),
        ),
    )
    destination.node.add_dependency(rule)
    destination.node.add_dependency(worker)
    destination.node.add_dependency(queue.node.find_child("Policy"))
    identity = _ses.CfnEmailIdentity(
        scope,
        "UserPoolSesIdentity",
        email_identity=AUTH_DOMAIN,
        dkim_attributes=_ses.CfnEmailIdentity.DkimAttributesProperty(
            signing_enabled=True
        ),
        configuration_set_attributes=_ses.CfnEmailIdentity.ConfigurationSetAttributesProperty(
            configuration_set_name=configuration_set.ref
        ),
        feedback_attributes=_ses.CfnEmailIdentity.FeedbackAttributesProperty(
            email_forwarding_enabled=False
        ),
    )
    identity.add_resource_dependency(destination)
    return identity, configuration_set.ref


class CognitoReplicaSesStack(Stack):

    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        self.identity, self.configuration_set_name = _create_ses_identity(self)
        self.identity_arn = self.format_arn(
            service="ses", resource=f"identity/{self.identity.ref}"
        )


class CognitoDomainStack(Stack):

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        replica_identity: _ses.CfnEmailIdentity,
        **kwargs,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)

        account = Stack.of(self).account
        region = Stack.of(self).region

    ### HOSTZONE ###

        policy_statement = _iam.PolicyStatement(
            principals = [
                _iam.ServicePrincipal('route53.amazonaws.com')
            ],
            actions = [
                'logs:CreateLogStream',
                'logs:PutLogEvents'
            ],
            resources=[
                'arn:aws:logs:'+region+':'+account+':log-group:*'
            ]
        )

        resourcepolicy = _logs.ResourcePolicy(
            self, 'resourcepolicy',
            policy_statements = [
                policy_statement
            ],
            resource_policy_name = 'Route53LogsPolicyAuth4n6irCom'
        )

        logs = _logs.LogGroup(
            self, 'logs',
            log_group_name = '/aws/route53/auth4n6ircom',
            retention = _logs.RetentionDays.THIRTEEN_MONTHS,
            removal_policy = RemovalPolicy.DESTROY
        )

        self.hostzone = _route53.PublicHostedZone(
            self, 'hostzone', 
            zone_name = AUTH_DOMAIN,
            comment = AUTH_DOMAIN,
            accelerated_recovery_enabled = True,
            query_logs_log_group_arn = logs.log_group_arn
        )

        primary_identity, self.configuration_set_name = _create_ses_identity(self)
        self.primary_identity_arn = self.format_arn(
            service="ses", resource=f"identity/{primary_identity.ref}"
        )
        for region, identity in (
            ("Primary", primary_identity),
            ("Replica", replica_identity),
        ):
            for index in range(1, 4):
                _route53.CfnRecordSet(
                    self,
                    f"Ses{region}DkimRecord{index}",
                    hosted_zone_id=self.hostzone.hosted_zone_id,
                    name=getattr(identity, f"attr_dkim_dns_token_name{index}"),
                    type="CNAME",
                    ttl="300",
                    resource_records=[
                        getattr(identity, f"attr_dkim_dns_token_value{index}")
                    ],
                )
