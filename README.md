# Cognito identity provider

This CDK app creates a Cognito Plus user pool in `us-east-1`, with a replica
in `us-west-2` and Managed Login v2 at `auth.4n6ir.com`. It also configures
regional SES identities, security logs, and confidential app clients for the
Dashboard, Agent, Beta, Indicator, Identity, Notification, and Certificate integrations.

## Authentication

- Managed Login requires a password at sign-up. MFA is required: users sign in
  with their password and an authenticator-app code, or with a registered
  passkey that verifies the user. Email OTP is not available as a first
  sign-in factor because Cognito does not support it with required MFA.
- Passkeys must be registered after initial authentication. They are an
  alternative first factor, not a second factor after a password. Managed Login
  prompts users to set up MFA; test enrollment and both sign-in methods before
  using this configuration. Cognito can issue tokens on a new user's first
  sign-in after email confirmation, before an authenticator is enrolled.
  See [Cognito MFA behavior](https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-mfa.html).
- Users can register a passkey on Cognito's Managed Login
  `/passkeys/add` page after signing in. The application must link or redirect
  them there with an active Managed Login session, its client ID, registered
  redirect URI, and required OAuth parameters. See
  [AWS passkey registration guidance](https://repost.aws/knowledge-center/cognito-passwordless-authentication).
- Have a verified administrator recovery process for lost authenticators.
  Cognito supports
  [resetting a TOTP token](https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminDeleteSoftwareToken.html).
- Confirmed self-registrations are added to both `Dashboard` and
  `Agent`: Dashboard and Agent are birthright access. `Beta`, `Indicator`,
  `Identity`, `Notification`, and `Certificate`
  membership must be explicitly granted by an administrator; sign-up never grants it.
  The post-confirmation function can use the user pool's KMS key only through
  Cognito. After a failed confirmation trigger, check whether the user was
  confirmed without group membership and repair the membership if needed.
- The confidential clients use the OAuth
  authorization-code flow, refresh token rotation, and the `openid`, `email`, and `profile`
  scopes. Callbacks are `/callback` and sign-out URLs are `/` on these origins:
  - Dashboard: `https://4n6ir.com` and `https://www.4n6ir.com`.
  - Agent: `https://agent.4n6ir.com`.
  - Beta: `https://beta.4n6ir.com`.
  - Indicator: `https://ioc.4n6ir.com`.
  - Identity: `https://iam.4n6ir.com`.
  - Notification: `https://alert.4n6ir.com`.
  - Certificate: `https://cert.4n6ir.com`.

- Access and ID tokens last 15 minutes; refresh tokens last one day. Managed
  Login SSO can be silently reused for 15 minutes after authentication. A
  refresh token can still renew tokens during its lifetime.
- Session tracking is enabled with Cognito's default limit of 20 active token
  sessions per user. New sign-ins can evict the least recently used session.
  Administrators can list and revoke individual sessions with Cognito APIs;
  the application must implement its own session-management interface.
- The custom domain requires TLS 1.3.

The Lambda@Edge integration must redirect unauthenticated requests to Managed
Login using the appropriate confidential app client ID, use PKCE, and validate
token signatures, issuer, expiration, token use, and client ID. It must use the
client secret from Secrets Manager when exchanging the authorization code at
the OAuth token endpoint; never expose the secret in a browser. Use the token
endpoint to refresh rotated tokens; `REFRESH_TOKEN_AUTH` is not enabled. Tokens
from both Regions use the updated issuer for the primary Region.

Dashboard is the initial landing application. Its tiles and the Agent, Beta, and Indicator
applications are outside this repository. Each linked application must use its
own OAuth flow and validate its own client ID, rather than accepting Dashboard
tokens as its own. Managed Login can reuse the browser's Cognito SSO session
within the configured 15-minute window. Applications must enforce their
corresponding `cognito:groups` membership on protected requests; hiding a tile
is not authorization, and an app client alone does not restrict which pool
users can authenticate. Beta, Indicator, Identity, Notification, and Certificate
must reject users without their respective groups, even if they can authenticate
with Cognito.

Grant or revoke these memberships administratively in the primary Region. Users
must obtain fresh tokens to see updated group claims; issued tokens retain their
claims until expiry.

The replicated `credentials` Secrets Manager secret contains project-labeled
credentials in this form:

```json
{
  "Dashboard": {"CLIENT_ID": "...", "CLIENT_SECRET": "..."},
  "Agent": {"CLIENT_ID": "...", "CLIENT_SECRET": "..."},
  "Beta": {"CLIENT_ID": "...", "CLIENT_SECRET": "..."},
  "Indicator": {"CLIENT_ID": "...", "CLIENT_SECRET": "..."},
  "Identity": {"CLIENT_ID": "...", "CLIENT_SECRET": "..."},
  "Notification": {"CLIENT_ID": "...", "CLIENT_SECRET": "..."},
  "Certificate": {"CLIENT_ID": "...", "CLIENT_SECRET": "..."}
}
```

Each integration must select its project before reading these fields. All seven
clients have matching Managed Login branding. Add future project entries to
the CDK-managed secret; manual changes may be overwritten
by stack updates. All projects in this secret are readable together, not
independently. Cognito replicates the client configuration and secret to the
replica pool as well.

Each Region has three advanced String parameters: `/cognito/secret` contains the
regional secret ARN, `/cognito/encrypt` contains the regional KMS key ARN, and
the non-secret `/cognito/issuer` contains the primary pool's `UpdatedIssuer`.
The issuer is identical in both Regions, including during failover.
Each regional RAM share grants access to those parameters to the Domains,
Agent, Beta, Indicator, Notify, and Ctlogs accounts identified by `/account/domains`, `/account/agent`,
`/account/beta`, `/account/ioc`, `/account/notify`, and `/account/ctlogs` in that Region. Each parameter must contain the same
corresponding account ID in both Regions. The secret's resource policy and the
regional KMS key policies separately delegate secret reads and decrypt to
all six accounts. Each destination account must grant its execution role
`ssm:GetParameter` for the shared parameter ARNs, `secretsmanager:GetSecretValue` for the
regional secret ARNs, and `kms:Decrypt` for the regional key ARNs. Discover
shared parameters with `aws ssm describe-parameters --shared` in each Region;
cross-account `GetParameter` requires the full parameter ARN, not its name.
Accept the RAM invitations if required by the organization configuration.
Restrict secret and key delegation to the roles when their ARNs are known.
All six accounts can read every project's credentials in this single secret;
JSON entries do not provide separate access boundaries.

Cognito and the secret share one customer-managed multi-Region KMS key: a
primary in `us-east-1` and its related replica in `us-west-2`. Each regional
secret uses its local key ARN, also published in `/cognito/encrypt`. Key
policies are managed separately in each Region. External accounts can decrypt
only through Secrets Manager with the encryption context for the `credentials`
secret; this delegation does not grant access to Cognito-encrypted data.

The Domains Lambda should discover `/cognito/issuer` using the same regional
fallback approach as the credentials: read its full shared parameter ARN in
`us-east-1`, falling back to the ARN in `us-west-2` if the primary regional read
fails. Grant its execution role `ssm:GetParameter` for both issuer parameter
ARNs. Use the returned value for token issuer validation; do not switch to a
replica-specific issuer during failover. No secret read or KMS decrypt is needed
to retrieve the issuer.

The separate `4n6ir.com` landing dashboard's authentication is not implemented
in this repository. Advanced parameters and replicated secrets incur regional
storage and API charges.

The secret does not secure CloudFront by itself. The edge integration must
implement authorization-code + PKCE, protect its cookies, validate tokens
and authorization on every protected request, and prevent direct origin
access. It needs the Cognito domain, issuer, callback URLs, and pool ID as
non-secret configuration. Self-registration is enabled and all confirmed
self-registrations join `Dashboard` and `Agent`; requiring either group alone does not
restrict access to a pre-approved audience. Secret replication is asynchronous;
test regional reads and failover. Changing Cognito client credentials outside
CDK does not automatically update this stored secret.

## Manage IAM

`CognitoDashboardStack` runs a single 256 MB Python Lambda in `us-east-2`
with the default 512 MB `/tmp` and a 29-second timeout. Its function URL
uses `AWS_IAM`. The stack grants CloudFront access only for distribution
`E191QX8KEQOEJJ` in the Domains account identified by `/account/domains` in
`us-east-2`, and outputs `FunctionUrl` and `FunctionArn`. The URL is not
publicly invokable without an authorized IAM signature.

The dashboard uses the Identity confidential client and requires current
`Identity` group membership. Assign the first administrator in the primary
pool using Cognito before connecting CloudFront. Sign-in uses authorization
code + PKCE, a single-use state value, and server-side session records with
secure, HTTP-only cookies. Cognito's `userInfo` endpoint validates the access
token and supplies the user identity; the dashboard checks live group
membership on every request and displays the email returned by `userInfo`
beside Sign out. Sessions expire after at most 15 minutes. Group
reads fall back to `us-west-2` if the primary is unavailable; replication is
eventually consistent, so recent membership changes might not immediately
appear there. All changes to group membership and IP blocks require the
primary Region. Sign-out clears this application session and Cognito's
browser login, but does not revoke sessions in other applications.

For example, to grant the first administrator access:

```sh
aws cognito-idp admin-add-user-to-group --profile cognito --region us-east-1 \
  --user-pool-id "$USER_POOL_ID" --username "$USERNAME" --group-name Identity
```

The dashboard has Blocked, Groups, Health, Logins, and Users views.
Groups lists users in a selected CDK-defined group and can add or remove
confirmed users with verified email. Users lists those eligible users.
Logins presents recent successful sign-ins by Region from the
first 60 events returned per Region, including available IP and device
information. SES views show account health, the latest available hourly
reputation samples and a sample of at most
1,000 feedback records per Region and indicate when more records exist.
Missing information is not equivalent to healthy status.

After cleanup, the dashboard automatically blocks up to the 200 most recently
collected distinct public signup IPs with unexpired 30-day evidence, excluding
allow exceptions, trusted IPs, and previously manually unblocked IPs.
An unconfirmed signup is not proof of malicious activity; blocking shared IPs
can affect legitimate users. Newer evidence can cause a previously manually
unblocked IP to be blocked again. External blocks are retained only while
capacity remains; newer signup IPs take priority.
The Blocked view shows the block time (when recorded) and evidence
expiry. The Trust button excludes a dashboard-managed IP from automatic
blocking for 30 days, or until trust is removed. Trust does
not create a Cognito allow exception or override external blocks or other
threat protections. After trust expires, remaining signup evidence can cause
the IP to be blocked again at the next reconciliation.
Allow exceptions and other threat protection settings are preserved. Cleanup
publishes a reconciliation event, and hourly reconciliation also removes
managed blocks whose evidence has expired. Manage blocks through the dashboard
rather than changing them concurrently with the console, CLI, or CDK: Cognito
has no conditional update for its risk configuration, and concurrent updates can
overwrite one another. Reconciliation requires `us-east-2` and the primary
pool to be available.
The dashboard state table is retained on stack deletion; remove managed
blocks before deleting the stack or its reconciliation schedule.
Active and pending block ownership records have no TTL: their ownership is
needed until reconciliation removes the corresponding Cognito block.
Login flows expire after 10 minutes, sessions after at most 15 minutes,
and trust records after 30 days.

The dashboard uses strongly consistent DynamoDB queries against
`cognito-dashboard-state-query` and `cognito-unconfirmed-signup-evidence-query`;
both regional feedback tables are named `cognito-ses-feedback-query`.
Each uses a shared partition key and the original record identifier as its
sort key. This supports query pagination and strong consistency but is intended
for this application's modest write and read volume, not unbounded throughput.

Configure the CloudFront distribution in the Domains account with the Lambda
URL origin and OAC **always sign**, disable caching
including errors, forward cookies, query strings, `Origin`, and
`x-amz-content-sha256`, and allow POST. The dashboard computes the required
SHA-256 payload hash in the browser. CDK manages both Lambda permissions,
scoped to the exact distribution ARN; OAC authenticates CloudFront to Lambda,
not the viewer.

Create `iam.4n6ir.com` and the distribution certificate in the Domains
account. Test unauthorized direct URL access, non-Identity users, session
expiry, origin checks, group changes, trust and automatic IP expiry,
both regional SES paths, and primary outage behavior before use. CloudFront
can host a WAF, but this stack does not create one. Review CloudWatch errors
and SES dead-letter queue depth; no alarms are configured for them.

## Deployment

Commands use the `cognito` AWS profile. Install the CDK CLI and set up the local
Python environment once:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

CDK uses `.venv` automatically; activation is not needed. To diff all stacks,
run `cdk diff --profile cognito`. CDK ignores `--all` for `diff` and prints a
warning, but still diffs all stacks when none are specified. Bootstrap
`us-east-1`, `us-east-2`, and `us-west-2` with the `lukach` qualifier if they are not
already bootstrapped.

### Continuous deployment

The GitHub Actions workflow runs tests and deploys on pushes to `main`,
monthly, and manual workflow dispatches. `CognitoStack` provisions its
`cognito` CodeBuild GitHub Actions runner in `us-east-2`, following the
[Distillery runner pattern](https://github.com/johnlukach/distillery).
It uses the `WORKFLOW_JOB_QUEUED` webhook and the workflow label
`codebuild-cognito-${{ github.run_id }}-${{ github.run_attempt }}`.

The runner uses an available GitHub CodeConnections connection.
Its GitHub App installation must have access to `4n6ir/cognito` and permission
to manage webhooks. Deploy the runner before relying on the workflow:

```sh
cdk deploy CognitoStack --profile cognito \
  --parameters "CognitoStack:GitHubConnectionArn=$(aws codeconnections list-connections \
    --profile cognito --region us-east-2 \
    --query "Connections[?ConnectionName=='cognito' && ProviderType=='GitHub' && ConnectionStatus=='AVAILABLE'].ConnectionArn | [0]" \
    --output text)"
```

Confirm that the query returns one connection ARN, not `None`, before deploying.
CloudFormation retains the parameter for subsequent stack updates. The
project explicitly selects this connection instead of relying on account-level
CodeBuild source credentials. Its service role receives connection access in
an inline role policy so permissions exist when CodeBuild creates the project.
No GitHub token is stored in this repository.

Set the repository Actions secret `ROLE` to the ARN of the GitHub OIDC role
created by `CognitoStack`, available as the `GitHubActionsRoleArn` output.
The CodeBuild service role only runs the build and accesses its source and logs.
Workflow deployment permissions come from assuming the OIDC role, not the
runner role.
Deploy `CognitoStack` once with an administrator before enabling the workflow
so the role has permission to read the encrypted risk configuration.
The role trusts all refs in this repository using GitHub's
immutable owner and repository IDs; protect `main` and restrict the role's
trust and permissions as appropriate.

The workflow runs the Python and dashboard JavaScript tests, then deploys the
primary pool and replica registration first, waits up
to ten minutes for shared threat-protection settings to match, then deploys
the regional configuration and clients. The runner needs access to AWS,
GitHub, npm, and PyPI. Like Distillery, it uses the AWS-managed Ubuntu standard
7.0 image (`aws/codebuild/standard:7.0`); the workflow selects its bundled
Python 3.13 runtime through `PYTHON_313_VERSION`. Docker privileged mode is
disabled. The on-demand runner has no idle compute charge; CodeBuild charges
for build duration. Build logs are available under `/aws/codebuild/cognito`.
GitHub Actions checks out committed code; local worktree changes are not deployed.
Initial SES verification, DNS delegation, bootstrapping, and the checks below
remain manual prerequisites; a successful workflow does not verify sign-in,
email delivery, or regional failover.

After merging to `main`, the push starts the `cognito` workflow. Monitor it
with `gh run list --workflow cognito.yaml`. A successful run must complete the
tests, primary deployment, replication check, and regional deployment.
To start another run manually, use `gh workflow run cognito.yaml --ref main`.

### 1. Deploy and verify email

```sh
cdk deploy --profile cognito CognitoReplicaSesStack CognitoDomainStack
```

The domain stack manages the public `auth.4n6ir.com` hosted zone, the
`us-east-1` SES identity, and DKIM records for both Regions. The replica SES
identity is a separate stack because SES identities are regional. Confirm that
the stack's hosted zone is authoritative and delegated from `4n6ir.com`; do
not create a duplicate if another zone is already authoritative.

Wait for DNS propagation and verify SES in **both** Regions:

```sh
aws sesv2 get-email-identity --profile cognito --region us-east-1 \
  --email-identity auth.4n6ir.com
aws sesv2 get-email-identity --profile cognito --region us-west-2 \
  --email-identity auth.4n6ir.com
```

In each response, confirm that `VerificationStatus` and
`DkimAttributes.Status` are `SUCCESS` and `VerifiedForSendingStatus` is
`true`. Also confirm SES production sending access and that sending is enabled
in both Regions:

```sh
aws sesv2 get-account --profile cognito --region us-east-1
aws sesv2 get-account --profile cognito --region us-west-2
```

Check `ProductionAccessEnabled` and `SendingEnabled`. CloudFormation stack
completion alone does not establish SES verification or production access.

Cognito sends codes from `no-reply@auth.4n6ir.com` with replies to
`hello@4n6ir.com`; the stacks do not create an inbox. The verification and
blocked sign-in emails match the dashboard branding and remain readable when
images are blocked. Deploying a change to the risk settings, including the
blocked sign-in email, can clear the Cognito IP block list until the next
dashboard reconciliation.
Each regional SES
configuration publishes bounce, complaint, rejection, and delivery-delay
events to EventBridge, then an encrypted SQS queue and Lambda store feedback
in the regional `cognito-ses-feedback-query` DynamoDB table. Records expire after
90 days; DynamoDB removes expired records asynchronously. The table stores
recipient addresses, so access must be restricted. Failed events are retained
in the regional dead-letter queue for 14 days. Monitor queue depth and test
both regional feedback paths with the SES mailbox simulator before relying on
them; email notifications are no longer sent.

Both regional SES configuration sets enable Auto Validation with the
SES-managed threshold. SES suppresses sends to addresses that fail validation;
this can prevent delivery of sign-in and recovery emails. Suppressed sends
still count toward the sending quota and incur the outgoing message fee plus
the Auto Validation fee. SES reports them as bounce events with the
`EmailValidationSuppressed` subtype.

### 2. Deploy Cognito

Ensure `4n6ir.com` has a publicly resolvable A record for the Cognito custom
domain prerequisite. Deploy the primary pool and register the replica first:

```sh
cdk deploy --profile cognito CognitoIdpStack CognitoReplicaKeyStack CognitoReplicaStack
```

Wait for the primary risk settings to replicate to the secondary before deploying
its regional notification configuration. Compare the output of the following
commands using the `UserPoolId` stack output; the risk actions and templates
must match, although the regional SES source ARN can differ:

```sh
aws cognito-idp describe-risk-configuration --profile cognito --region us-east-1 \
  --user-pool-id <user-pool-id>
aws cognito-idp describe-risk-configuration --profile cognito --region us-west-2 \
  --user-pool-id <user-pool-id>
```

Replication is eventually consistent. Repeat the comparison before subsequent
updates to risk actions or email templates; the replica only accepts regional
changes to the notification source ARN and sender. The replica stack uses a
custom resource to set the regional notification settings on the replicated
risk configuration. Removing the custom resource does not reset the replica
risk settings. Then deploy:

```sh
cdk deploy --profile cognito CognitoReplicaConfigurationStack CognitoCredentialsStack \
  CognitoReplicaCredentialsParametersStack CognitoManagedLoginStack CognitoDashboardStack
```

The replica registration stack is in `us-east-1`; its KMS replica key and
regional configuration are in `us-west-2`. The replica's
`UserPoolTagsAtCreate` values are immutable and must remain fixed in code.
App-wide tags must exclude `AWS::Cognito::UserPoolReplica`; current replica
tags are managed by `CognitoReplicaConfigurationStack`. Changing creation tags
requires resource replacement, which fails for a registered pool/Region pair.
Do not rename or delete the replica to resolve a tag-only update failure.
Before deployment, confirm that
the `/account/domains`, `/account/agent`, `/account/beta`, `/account/ioc`,
`/account/notify`, and `/account/ctlogs` SSM parameters
exist in both Regions and each contains the corresponding destination account
ID. The credentials stack depends on the primary key and replica configuration;
the replica parameter stack depends on the credentials stack, replica
configuration, and regional key. Managed Login depends on the credentials and
replica configuration stacks. Ensure the named `/cognito/*` parameters do not already
belong to another stack before deployment.

### 3. Validate before production

Synthesis is not a live deployment test. Before directing users to the pool:

1. Confirm all stacks completed, the `us-west-2` replica is active, and the
   custom domain and certificate are ready.
2. Test self-registration, confirmation, TOTP enrollment, password plus TOTP,
   passkey registration and sign-in, and assignment to both `Dashboard`
   and `Agent`, but not `Beta`. Verify
   email-OTP-only sign-in is unavailable and test recovery for an authenticator.
   Once the applications exist, test every client's callback URLs, token
   validation, refresh, sign-out, and authorization. Confirm that Beta rejects
   users without `Beta` and that each application rejects another client's
   tokens.
3. Check Cognito security and notification logs in both Regions and test SES
   delivery and feedback.
4. Test automatic failover, replica sign-in and email delivery, and failback.
   Verify that the primary health-check prefix remains primary-specific during
   failover; an override alone does not test detection of an endpoint failure.
5. Test TLS 1.3 client compatibility, session listing and revocation, and
   reauthentication after the SSO and refresh-token limits. Test that the
   verification template also reads correctly for password resets.
6. Confirm both regional RAM shares and the shared parameter values. After the
   Domains account grants its edge role permissions, test reading the
   confidential client secret in both Regions without logging its value,
   confirm the replica is in sync, and test regional read failover. Verify that
   both `/cognito/issuer` parameters equal the primary `UpdatedIssuer` output
   and that the Domains Lambda can read either shared issuer parameter. Test the
   edge authentication, callback, authorization and origin restrictions
   before exposing the dashboard.

Plus threat protection blocks compromised passwords at sign-in, sign-up, and
password change. Low- and medium-risk sign-ins are allowed; high-risk sign-ins
are blocked and the user is emailed with recovery guidance. The pool-wide
settings apply only to clients without their own risk configuration. Check for
client-level overrides and verify the effective configuration in both Regions.
Risk-based MFA requires optional MFA and is not used with required MFA.

Review risk events and false positives before deploying enforcement changes;
AWS recommends at least two weeks of audit data. Switching an enforced pool
to audit mode temporarily removes its automatic protections. Test password
reset, blocked-sign-in notifications, and SES delivery in both Regions. A
blocked compromised password can require a password reset; password resets
are unavailable in the replica during failover. AWS also documents that TOTP
MFA is not supported in secondary replicas, so test and plan access accordingly.
Threat protection is not a rate limiter; registration-specific AWS WAF rules
are described below. Managed Login automatically
includes device information in security logs; remembered devices are separate
and can bypass MFA, so they are not enabled here.

## Registration abuse protection

`CognitoIdpStack` attaches one regional AWS WAF web ACL directly to the primary
`us-east-1` pool, protecting all app clients together. The default action
is Allow. The rules run in priority order:

| Rule | Scope | Action |
| --- | --- | --- |
| `RegistrationIpReputation` | AWS Amazon IP reputation list, scoped to signup and resend requests | AWS defaults: block reputation/reconnaissance matches; count the DDoS IP list |
| `SignupRateLimit` | Managed Login `POST /signup` or Cognito API `SignUp` | Block above approximately 10 requests per source IP per 5 minutes |
| `ResendCodeRateLimit` | Managed Login `/signup/confirm/resend-code`, `/resendcode` (including GET, which sends a code), or Cognito API `ResendConfirmationCode` | Block above approximately 10 requests per source IP per 5 minutes |
| `AnonymousIpList` | AWS Anonymous IP list, all requests to the primary pool | Count anonymous IP and hosting-provider matches |
| `BotControl` | All requests to the primary pool, excluding TOTP setup operations | AWS Bot Control Common defaults, except `SignalNonBrowserUserAgent` is Count |
| `LoginSignupCaptcha` | HTML GET `https://auth.4n6ir.com/login` and `/signup`, excluding TOTP operations | CAPTCHA |

API operations are matched using Cognito's `x-amzn-cognito-operation-name`
header, not request bodies. Browser paths are URL-decoded and normalized.
Signup page views are not counted. Each rate limit combines its browser and API
traffic across Dashboard, Agent, and Beta; switching app clients does not reset
the source-IP counter. Shared NATs share the same limit. AWS rate enforcement
is approximate, not an exact request quota, and distributed or slow bots can
remain below the limits.

The Managed Login v2 resend form posts to `/signup/confirm/resend-code`.
The confirmation form posts to `/signup/confirm`, which is deliberately not
rate-limited.

The CAPTCHA is shown when the browser loads the login or signup page as HTML.
`/signup` can be opened directly, so both paths are covered; one solve covers
both until the WAF token's immunity period (default 5 minutes) expires.
Managed Login can also navigate between pages without a full HTML page load;
those requests do not display the CAPTCHA. Login and signup POSTs and Cognito
API requests are not covered, so scripts can skip it. Test the complete login,
signup, and TOTP flow.
Bot Control also inspects sign-in and API requests. All clients are expected to
be web browsers, so `CategoryHttpLibrary` blocks scripts and HTTP libraries.
Before adding a mobile app or a service that calls the Cognito API, override it
to Count and test that client. `SignalNonBrowserUserAgent` is in Count.
Managed Login calls `AssociateSoftwareToken` and `VerifySoftwareToken` with its
own SDK client, which Bot Control treats as a bot, so both are excluded.
Without the exclusion, TOTP setup fails with "Invalid input".
Review logs and test real clients before deploying blocking actions. No
country restrictions or blanket VPN blocking is configured. The
read-only `us-west-2` replica has no WAF association, so these rules do not
protect requests routed there during failover.

Anonymous IP Count matches can include legitimate VPN, proxy, and hosting
traffic. Review the rule labels and logs before deciding whether to block
either rule. The group-level Count override also prevents future rules in
the managed group from blocking by default.

CloudWatch metrics are enabled for the ACL and every rule. The
`RegistrationWebAclArn` and `RegistrationWafLogGroup` stack outputs identify
the resources. Blocked, counted, and CAPTCHA matches are logged for 13 months in
`aws-waf-logs-CognitoIdpStack-registration`; ordinary allowed traffic is dropped.
Query strings and authorization, cookie, and referer headers are redacted,
and sampled requests are disabled. The log group is retained on stack removal.
Cognito security, Route 53 query, SES feedback, dashboard, and cleanup Lambda
log groups are also retained for 13 months.

For initial rollout or rule changes, deploy the rules in Count mode first
(the managed group's override and both rate-rule actions), inspect matches
from real browser and API traffic, then deploy the committed blocking actions.
Test invalid registration requests without creating accounts, verify the
rate-limit matches and subsequent blocks, and check that normal login pages
still load. Test an interactive signup and TOTP enrollment before a wider launch.
Do not add broad CAPTCHA rules: they can break Managed Login TOTP registration.
See [Cognito WAF integration](https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-waf.html)
and [Managed Login endpoints](https://docs.aws.amazon.com/cognito/latest/developerguide/managed-login-endpoints.html).

Through January 31, 2027, Bot Control Common costs $10/month per ACL, plus
request fees after the first 10 million requests per month. CAPTCHA attempts
and the additional WAF rules also incur charges, in addition to the ACL,
request and CloudWatch logging costs.
AWS lists a February 1, 2027 pricing change to $0.01 per protected resource-hour
(about $7.30/month), plus requests, including Bot Control Common and CAPTCHA
without separate ACL/rule charges for standard pay-as-you-go customers.
Check [AWS WAF pricing](https://aws.amazon.com/waf/pricing/) before estimating
costs. Cleanup below does not undo signup MAUs; WAF aims to prevent unwanted
registrations before creation, but is not a guarantee against bot costs.

## Unconfirmed registration cleanup

An EventBridge rule in `us-east-1` invokes the cleanup Lambda at the start of
every hour UTC (`cron(0 * * * ? *)`). It paginates `ListUsers` with the
`UNCONFIRMED` status filter, then disables registrations at least one hour old,
records their available signup events, and deletes them in the primary pool.
Depending on timing, an eligible registration is normally removed between one
and two hours after creation. Registrations without a valid creation timestamp
are skipped and logged. The read replica in `us-west-2` has no cleanup schedule;
primary deletions replicate there.

The job deliberately does not call `AdminGetUser`, which counts a queried user
toward MAUs. `ListUsers` is eventually consistent, so a recently confirmed user
can race with cleanup and have to register again. This is the accepted tradeoff
for this cleanup policy. Profiles returned with other statuses are skipped.
See [AWS MAU rules](https://docs.aws.amazon.com/cognito/latest/developerguide/quotas.html#monthly-active-users).

The primary-region DynamoDB evidence table stores the account identifier,
email when available, and signup events including any reported IP and device
information. These are leads, not proof of abuse; events or fields may be
absent. Records expire 30 days after collection; DynamoDB TTL deletion is
asynchronous, so consumers must also check the expiration timestamp. The table
is retained on stack deletion. If collecting or storing evidence fails, the
invocation fails without deleting that account; it may already be disabled.

Cleanup does **not** reverse MAU charges: a successful sign-up already counts
as monthly activity, even if the user never confirms or is later deleted.
Deleting and re-registering can create another billable identity. Preventing
bot sign-ups is necessary to avoid their initial sign-up and email costs.
Lambda, EventBridge, CloudWatch Logs, and KMS usage can also incur small charges;
this is registration hygiene, not a billing reset or bot-prevention control.

The Lambda has one concurrent execution, a 15-minute timeout, SDK retries for
transient errors, and up to two asynchronous retries within two hours. Already
deleted users are skipped; unexpected failures fail the invocation rather than
reporting success. Check Lambda error/throttle metrics and its 30-day log group.
Logs contain counts, not usernames or email addresses. If a large backlog
exceeds the execution window, completed deletions remain in effect and retries
or the next scheduled run processes remaining registrations.

## Point-in-time recovery

Cognito automatically enables point-in-time recovery for eligible Plus pools,
with up to 14 days of user-data history; no CDK setting is required. Confirm
that recovery is available in the Cognito console. Recoveries are initiated in
the primary Region, pause writes even while the preview is pending, and
replicate restored user data to the replica. Recovery does not restore pool
configuration, app clients, sessions, or remembered devices. See the
[AWS recovery documentation](https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-point-in-time-recovery.html)
before initiating one.

## Regional failover

The Route 53 health check requests the primary Region's separate Cognito prefix
domain login page every 30 seconds, with a threshold of three failures. Cognito
uses the health status to route `auth.4n6ir.com` to the replica and back; the
Route 53 alias records themselves are not failover records.

This is an HTTPS availability check, not an end-to-end sign-in or email test.
Route 53 accepts both 2xx and 3xx responses, including redirects. Detection and
routing take time, and three failures do not guarantee a 90-second failover.
The prefix includes the account ID for uniqueness but may still conflict with
an existing Cognito domain.

The standard 30-second interval avoids the higher-cost fast interval.
[Route 53 pricing](https://aws.amazon.com/route53/pricing/) lists a base charge
and an HTTPS feature charge. Confirm Cognito endpoint eligibility for the
free allowance and the actual charge with AWS billing.

The secondary can authenticate existing users but cannot create users, reset
passwords, or update profiles. It is not a writable primary. Replication is
eventually consistent, so recent changes might not have arrived. Applications
calling Cognito APIs directly need their own regional routing.

### Manual override and failback

Automatic routing is the default. If a user-impacting issue is not detected by
the check, an operator can temporarily force Managed Login to `us-west-2`. Test
this procedure before production. The same custom domain is used in both
Regions; DNS alone does not establish which Region served a sign-in.

1. Get the health-check ID and inspect its configuration:

   ```sh
   HEALTH_CHECK_ID=$(aws cloudformation describe-stacks --profile cognito \
     --region us-east-1 --stack-name CognitoManagedLoginStack \
     --query "Stacks[0].Outputs[?OutputKey=='FailoverHealthCheckId'].OutputValue | [0]" \
     --output text)
   aws route53 get-health-check --profile cognito --health-check-id "$HEALTH_CHECK_ID"
   ```

   Confirm the ID, hostname, and Cognito domain's routing configuration before
   proceeding. Do not use an empty or `None` ID.

2. Force the check unhealthy to request routing to `us-west-2`:

   ```sh
   aws route53 update-health-check --profile cognito --health-check-id "$HEALTH_CHECK_ID" \
     --disabled --inverted
   ```

   A disabled endpoint check is considered healthy, so inversion is also
   required. Check the settings and Route 53 health status, then test sign-in
   for an existing user. Use regional logs or metrics where available to
   corroborate routing. Propagation is not instantaneous.

3. When `us-east-1` is healthy, restore automatic monitoring:

   ```sh
   aws route53 update-health-check --profile cognito --health-check-id "$HEALTH_CHECK_ID" \
     --no-disabled --no-inverted
   ```

   Verify the settings and health status, then test sign-in and confirm
   failback. A healthy check alone does not prove authentication or email works.

The override changes a CDK-managed resource outside CloudFormation. Avoid
deployments while it is active, restore both settings afterward, and check for
drift. Disabled health checks continue to incur charges.
