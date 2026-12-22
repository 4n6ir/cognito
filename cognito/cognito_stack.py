from aws_cdk import (
    CfnOutput,
    CfnParameter,
    Stack,
    aws_codebuild as _codebuild,
    aws_iam as _iam
)

from constructs import Construct

class CognitoStack(Stack):

    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        account = Stack.of(self).account

        connection = CfnParameter(
            self, 'GitHubConnectionArn',
            type='String',
            description='ARN of the existing GitHub CodeConnections connection',
        )
        runner_role = _iam.Role(
            self, 'GitHubRunnerRole',
            assumed_by=_iam.ServicePrincipal('codebuild.amazonaws.com'),
            inline_policies={
                'Connection': _iam.PolicyDocument(statements=[_iam.PolicyStatement(
                    actions=[
                        'codeconnections:GetConnection',
                        'codeconnections:GetConnectionToken',
                        'codeconnections:UseConnection',
                    ],
                    resources=[connection.value_as_string],
                )]),
            },
        )
        runner = _codebuild.Project(
            self, 'GitHubRunner',
            project_name='cognito',
            role=runner_role,
            source=_codebuild.Source.git_hub(
                owner='4n6ir',
                repo='cognito',
                webhook=True,
                report_build_status=False,
                webhook_filters=[
                    _codebuild.FilterGroup.in_event_of(
                        _codebuild.EventAction.WORKFLOW_JOB_QUEUED
                    ),
                ],
            ),
            environment=_codebuild.BuildEnvironment(
                build_image=_codebuild.LinuxBuildImage.STANDARD_7_0,
            ),
        )
        runner_resource = runner.node.default_child
        if not isinstance(runner_resource, _codebuild.CfnProject):
            raise TypeError('GitHubRunner must have a CodeBuild project resource')
        runner_resource.add_property_override('Source.Auth', {
            'Type': 'CODECONNECTIONS',
            'Resource': connection.value_as_string,
        })
        CfnOutput(self, 'GitHubRunnerProjectName', value=runner.project_name)

        provider = _iam.OpenIdConnectProvider(
            self, 'provider',
            url = 'https://token.actions.githubusercontent.com',
            client_ids = [
                'sts.amazonaws.com'
            ]
        )

        github = _iam.Role(
            self, 'github',
            assumed_by = _iam.WebIdentityPrincipal(provider.open_id_connect_provider_arn).with_conditions(
                {
                    "StringLike": {
                        "token.actions.githubusercontent.com:sub": "repo:4n6ir@70550522/cognito@1471137286:*"
                    }
                }
            )
        )
        CfnOutput(self, 'GitHubActionsRoleArn', value=github.role_arn)

        github.add_managed_policy(
            _iam.ManagedPolicy.from_aws_managed_policy_name(
                'ReadOnlyAccess'
            )
        )   

        github.add_to_policy(
            _iam.PolicyStatement(
                actions = [
                    'cloudformation:CreateChangeSet',
                    'cloudformation:DeleteChangeSet',
                    'cloudformation:DescribeChangeSet',
                    'cloudformation:DescribeStacks',
                    'cloudformation:ExecuteChangeSet',
                    'cloudformation:CreateStack',
                    'cloudformation:UpdateStack',
                    'cloudformation:RollbackStack',
                    'cloudformation:ContinueUpdateRollback',
                    'cloudformation:DescribeStackEvents',
                    'cloudformation:GetTemplate',
                    'cloudformation:DeleteStack',
                    'cloudformation:UpdateTerminationProtection',
                    'cloudformation:GetTemplateSummary'
                ],
                resources = [
                    '*'
                ]
            )
        )

        github.add_to_policy(
            _iam.PolicyStatement(
                actions = [
                    's3:GetObject*',
                    's3:GetBucket*',
                    's3:List*',
                    's3:Abort*',
                    's3:DeleteObject*',
                    's3:PutObject*'
                ],
                resources = [
                    '*'
                ]
            )
        )

        github.add_to_policy(
            _iam.PolicyStatement(
                actions = [
                    'kms:Decrypt',
                    'kms:DescribeKey',
                    'kms:Encrypt',
                    'kms:ReEncrypt*',
                    'kms:GenerateDataKey*'
                ],
                resources = [
                    '*'
                ],
                conditions = {
                    "StringEquals": {
                        "kms:ViaService": "s3.us-east-1.amazonaws.com"
                    }
                }
            )
        )

        github.add_to_policy(
            _iam.PolicyStatement(
                actions = [
                    'kms:Decrypt',
                    'kms:DescribeKey',
                    'kms:Encrypt',
                    'kms:ReEncrypt*',
                    'kms:GenerateDataKey*'
                ],
                resources = [
                    '*'
                ],
                conditions = {
                    "StringEquals": {
                        "kms:ViaService": "s3.us-east-2.amazonaws.com"
                    }
                }
            )
        )

        github.add_to_policy(
            _iam.PolicyStatement(
                actions = [
                    'kms:Decrypt',
                    'kms:DescribeKey',
                    'kms:Encrypt',
                    'kms:ReEncrypt*',
                    'kms:GenerateDataKey*'
                ],
                resources = [
                    '*'
                ],
                conditions = {
                    "StringEquals": {
                        "kms:ViaService": "s3.us-west-2.amazonaws.com"
                    }
                }
            )
        )

        for region in ('us-east-1', 'us-west-2'):
            github.add_to_policy(
                _iam.PolicyStatement(
                    actions=['kms:Decrypt'],
                    resources=[
                        f'arn:{self.partition}:kms:{region}:{account}:key/mrk-*'
                    ],
                    conditions={
                        "StringEquals": {
                            "kms:ViaService": f"cognito-idp.{region}.{self.url_suffix}"
                        },
                        "StringLike": {
                            "kms:EncryptionContext:aws:cognito-idp:userpool-arn": [
                                f'arn:{self.partition}:cognito-idp:{pool_region}:{account}:userpool/*'
                                for pool_region in ('us-east-1', 'us-west-2')
                            ]
                        },
                    },
                )
            )

        github.add_to_policy(
            _iam.PolicyStatement(
                actions = [
                    'iam:PassRole'
                ],
                resources = [
                    'arn:aws:iam::'+str(account)+':role/cdk-lukach-cfn-exec-role-'+str(account)+'-us-east-1',
                    'arn:aws:iam::'+str(account)+':role/cdk-lukach-cfn-exec-role-'+str(account)+'-us-east-2',
                    'arn:aws:iam::'+str(account)+':role/cdk-lukach-cfn-exec-role-'+str(account)+'-us-west-2'
                ]
            )
        )

        github.add_to_policy(
            _iam.PolicyStatement(
                actions = [
                    'sts:GetCallerIdentity'
                ],
                resources = [
                    '*'
                ]
            )
        )

        github.add_to_policy(
            _iam.PolicyStatement(
                actions = [
                    'ssm:GetParameter',
                    'ssm:GetParameters'
                ],
                resources = [
                    'arn:aws:ssm:us-east-1:'+str(account)+':parameter/cdk-bootstrap/lukach/version',
                    'arn:aws:ssm:us-east-2:'+str(account)+':parameter/cdk-bootstrap/lukach/version',
                    'arn:aws:ssm:us-west-2:'+str(account)+':parameter/cdk-bootstrap/lukach/version'
                ]
            )
        )
