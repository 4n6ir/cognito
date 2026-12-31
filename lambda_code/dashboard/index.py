import base64
import hashlib
import hmac
import html
import ipaddress
import json
import logging
import os
import secrets
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

import ip_controls


ORIGIN = "https://iam.4n6ir.com"
AUTH = "https://auth.4n6ir.com"
REGIONS = ("us-east-1", "us-west-2")
GROUPS = ("Dashboard", "Agent", "Beta", "Indicator", "Identity", "Notification", "Certificate")
CONFIG = Config(connect_timeout=1, read_timeout=2, retries={"mode": "standard", "total_max_attempts": 1})
LOG = logging.getLogger(__name__)
LOG.setLevel(logging.INFO)
state = boto3.resource("dynamodb", region_name="us-east-2", config=CONFIG).Table(os.environ["STATE_TABLE"])
evidence = boto3.resource("dynamodb", region_name="us-east-1", config=CONFIG).Table(os.environ["THREAT_TABLE"])
clients = {region: boto3.client("cognito-idp", region_name=region, config=CONFIG) for region in REGIONS}
pool_id = os.environ["USER_POOL_ID"]


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


HTTP = build_opener(NoRedirect())


class AuthError(Exception):
    pass


class ServiceError(Exception):
    pass


def response(status, body="", *, content_type="text/html; charset=utf-8", location=None, cookies=()):
    headers = {
        "cache-control": "no-store",
        "content-type": content_type,
        "content-security-policy": (
            "default-src 'none'; script-src 'self'; connect-src 'self'; "
            "style-src 'unsafe-inline'; img-src https://cdn.4n6ir.com; "
            "form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
        ),
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
        "strict-transport-security": "max-age=31536000",
    }
    if location:
        headers["location"] = location
    result = {"statusCode": status, "headers": headers, "body": body}
    if cookies:
        result["cookies"] = list(cookies)
    return result


def json_response(status, value):
    return response(status, json.dumps(value, default=str), content_type="application/json")


def cookie(name, value, age):
    return f"__Host-{name}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={age}"


def cookies(event):
    result = {}
    for line in event.get("cookies", []):
        for part in line.split(";"):
            name, separator, value = part.strip().partition("=")
            if separator:
                if name in result:
                    raise AuthError("Duplicate cookie")
                result[name] = value
    return result


def key(kind, token):
    return f"{kind}#{hashlib.sha256(token.encode()).hexdigest()}"


def request_json(url, *, data=None, headers=None):
    request = Request(url, data=data, headers=headers or {})
    with HTTP.open(request, timeout=4) as result:
        return json.load(result)


def credentials():
    last_error = None
    for region, name in zip(REGIONS, ("PRIMARY_SECRET", "REPLICA_SECRET")):
        try:
            response = boto3.client("secretsmanager", region_name=region, config=CONFIG).get_secret_value(
                SecretId=os.environ[name]
            )
            credential = json.loads(response["SecretString"])["Identity"]
            return credential["CLIENT_ID"], credential["CLIENT_SECRET"]
        except (BotoCoreError, ClientError, KeyError, ValueError) as error:
            LOG.warning("Identity credentials unavailable in %s", region)
            last_error = error
    raise ServiceError("Identity credentials unavailable") from last_error


def oauth_token(data):
    client_id, client_secret = credentials()
    basic = base64.b64encode(f"{client_id}:{client_secret}".encode()).decode()
    return request_json(
        f"{AUTH}/oauth2/token",
        data=urlencode(data).encode(),
        headers={"Authorization": f"Basic {basic}", "Content-Type": "application/x-www-form-urlencoded"},
    )


def user_info(access_token):
    try:
        return request_json(f"{AUTH}/oauth2/userInfo", headers={"Authorization": f"Bearer {access_token}"})
    except HTTPError as error:
        if error.code in (400, 401, 403):
            raise AuthError("Session is no longer active") from error
        raise


def cognito_read(operation, **kwargs):
    last_error = None
    for region in REGIONS:
        try:
            return getattr(clients[region], operation)(UserPoolId=pool_id, **kwargs)
        except ClientError as error:
            code = error.response["Error"]["Code"]
            if code == "UserNotFoundException":
                raise AuthError("Cognito user no longer exists") from error
            if code not in (
                "InternalErrorException", "TooManyRequestsException",
                "ServiceUnavailableException", "RequestTimeout",
            ):
                raise ServiceError("Cognito request failed") from error
            last_error = error
        except BotoCoreError as error:
            last_error = error
    raise ServiceError("Cognito is unavailable") from last_error


def group_names(username):
    result = []
    token = None
    while True:
        arguments = {"Username": username}
        if token:
            arguments["NextToken"] = token
        page = cognito_read("admin_list_groups_for_user", **arguments)
        result.extend(group["GroupName"] for group in page["Groups"])
        token = page.get("NextToken")
        if not token:
            return result


def login():
    client_id, _ = credentials()
    flow = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    state.put_item(Item={
        "collection": "all", "id": key("flow", flow), "verifier": verifier, "expires": int(time.time()) + 600,
    }, ConditionExpression="attribute_not_exists(id)")
    query = urlencode({
        "client_id": client_id, "response_type": "code", "scope": "openid email profile",
        "redirect_uri": f"{ORIGIN}/callback", "state": flow, "code_challenge": challenge,
        "code_challenge_method": "S256",
    })
    return response(302, location=f"{AUTH}/oauth2/authorize?{query}", cookies=[cookie("flow", flow, 600)])


def callback(event):
    query = parse_qs(event.get("rawQueryString", ""), keep_blank_values=True)
    state_values = query.get("state", [])
    code_values = query.get("code", [])
    flow = cookies(event).get("__Host-flow", "")
    if len(state_values) != 1 or len(code_values) != 1 or not flow or not hmac.compare_digest(flow, state_values[0]):
        raise AuthError("Invalid login response")
    item = state.delete_item(Key={"collection": "all", "id": key("flow", flow)}, ReturnValues="ALL_OLD").get("Attributes")
    if not item or int(item["expires"]) <= int(time.time()):
        raise AuthError("Login expired")
    tokens = oauth_token({
        "grant_type": "authorization_code", "code": code_values[0],
        "redirect_uri": f"{ORIGIN}/callback", "code_verifier": item["verifier"],
    })
    access = tokens["access_token"]
    info = user_info(access)
    username = info["sub"]
    if "Identity" not in group_names(username):
        return response(403, "Identity group membership is required.", cookies=[cookie("flow", "", 0)])
    age = min(int(tokens["expires_in"]), 900)
    if age <= 0:
        raise AuthError("Expired login")
    session = secrets.token_urlsafe(32)
    state.put_item(Item={
        "collection": "all", "id": key("session", session), "access": access, "username": username,
        "expires": int(time.time()) + age,
    }, ConditionExpression="attribute_not_exists(id)")
    return response(302, location="/", cookies=[cookie("flow", "", 0), cookie("session", session, age)])


def authenticate(event):
    session = cookies(event).get("__Host-session", "")
    if not session:
        raise AuthError("Sign in required")
    item = state.get_item(Key={"collection": "all", "id": key("session", session)}, ConsistentRead=True).get("Item")
    if not item or int(item["expires"]) <= int(time.time()):
        raise AuthError("Session expired")
    info = user_info(item["access"])
    if info.get("sub") != item["username"] or "Identity" not in group_names(item["username"]):
        raise AuthError("Session is no longer authorized")
    return info


def overview():
    now = int(time.time())
    counts = ip_controls.recommendations(evidence, now)
    records = list(ip_controls.query(state))
    managed = {item["id"][6:]: item for item in records if item["id"].startswith("block#")}
    trusted = [
        {"ip": cidr.split("/")[0], "expires": expires}
        for cidr, expires in sorted(ip_controls.active_trusts(records, now).items())
    ]
    risk = cognito_read("describe_risk_configuration")["RiskConfiguration"]
    blocked = (risk.get("RiskExceptionConfiguration") or {}).get("BlockedIPRangeList") or []
    networks = [(cidr, ipaddress.ip_network(cidr, strict=False)) for cidr in blocked]
    summaries = []
    for cidr, network in networks:
        address = str(network.network_address)
        item = counts.get(address) if network.num_addresses == 1 else None
        record = managed.get(cidr)
        automatic = record and record.get("status") in ("active", "pending")
        summaries.append({
            "ip": address if network.num_addresses == 1 else cidr,
            "reason": "Unconfirmed signup evidence" if automatic else "External or unknown",
            "blocked_at": int(record["blocked_at"]) if automatic and "blocked_at" in record else None,
            "last_expires": item["last_expires"] if automatic and item else None,
            "can_trust": bool(automatic) and network.num_addresses == 1 and network.network_address.is_global,
            "overlaps": [
                other for other, other_network in networks
                if network.num_addresses == 1 and other_network.num_addresses > 1
                and network.network_address in other_network
            ],
        })
    return {"ips": summaries, "trusted": trusted}


def feedback():
    result = {}
    now = int(time.time())
    for region in REGIONS:
        regional = {}
        try:
            table = boto3.resource("dynamodb", region_name=region, config=CONFIG).Table(
                os.environ["FEEDBACK_TABLE"]
            )
            page = table.query(
                ConsistentRead=True, Limit=1000,
                KeyConditionExpression="#collection = :collection",
                ExpressionAttributeNames={"#collection": "collection"},
                ExpressionAttributeValues={":collection": "all"},
            )
            items = [item for item in page["Items"] if int(item["expires"]) > now]
            counts = {}
            for item in items:
                counts[item["event_type"]] = counts.get(item["event_type"], 0) + 1
            regional["feedback"] = {
                "sample_counts": counts,
                "sample_events": sorted(items, key=lambda item: item["occurred_at"], reverse=True)[:20],
                "partial": "LastEvaluatedKey" in page,
            }
        except (BotoCoreError, ClientError):
            LOG.exception("SES feedback read failed in %s", region)
            regional["feedback"] = {"error": "Feedback unavailable in this Region."}
        try:
            account = boto3.client("sesv2", region_name=region, config=CONFIG).get_account()
            regional["account"] = {
                name: account[name] for name in (
                    "SendingEnabled", "ProductionAccessEnabled", "EnforcementStatus", "SendQuota"
                ) if name in account
            }
        except (BotoCoreError, ClientError):
            LOG.exception("SES account health read failed in %s", region)
            regional["account"] = {"error": "SES account health unavailable in this Region."}
        try:
            cloudwatch = boto3.client("cloudwatch", region_name=region, config=CONFIG)
            now_utc = datetime.now(timezone.utc)
            metrics = cloudwatch.get_metric_data(
                StartTime=now_utc - timedelta(days=1), EndTime=now_utc,
                ScanBy="TimestampDescending",
                MetricDataQueries=[
                    {
                        "Id": identifier,
                        "MetricStat": {
                            "Metric": {"Namespace": "AWS/SES", "MetricName": name},
                            "Period": 3600, "Stat": "Maximum",
                        },
                    }
                    for identifier, name in (
                        ("bounce", "Reputation.BounceRate"),
                        ("complaint", "Reputation.ComplaintRate"),
                    )
                ],
            )
            regional["reputation"] = {
                metric["Id"]: {
                    "value": metric["Values"][0],
                    "time": metric["Timestamps"][0].isoformat(),
                    "status": metric.get("StatusCode", "Unknown"),
                } if metric["Values"] else None
                for metric in metrics["MetricDataResults"]
            }
        except (BotoCoreError, ClientError):
            LOG.exception("SES monitoring read failed in %s", region)
            regional["monitoring"] = {"error": "SES monitoring unavailable in this Region."}
        result[region] = regional
    return result


def signin_events(username):
    if not isinstance(username, str) or not username or len(username) > 128:
        raise ValueError("A valid username is required")
    result = {}
    for region in REGIONS:
        try:
            page = clients[region].admin_list_user_auth_events(
                UserPoolId=pool_id, Username=username, MaxResults=60
            )
            result[region] = [
                {
                    "time": str(event.get("CreationDate", "")),
                    "context": event.get("EventContextData", {}),
                    "risk": event.get("EventRisk", {}),
                }
                for event in page["AuthEvents"]
                if event.get("EventType") == "SignIn" and event.get("EventResponse") == "Pass"
            ][:20]
        except (BotoCoreError, ClientError):
            LOG.exception("Sign-in event read failed in %s", region)
            result[region] = {"error": "Sign-in events unavailable in this Region."}
    return result


def users(event):
    query = parse_qs(event.get("rawQueryString", ""), keep_blank_values=True)
    if len(query.get("token", [])) > 1:
        raise ValueError("Invalid pagination token")
    arguments = {"Filter": 'cognito:user_status = "CONFIRMED"', "Limit": 60}
    if query.get("token"):
        arguments["PaginationToken"] = query["token"][0]
    page = cognito_read("list_users", **arguments)
    result = []
    for user in page["Users"]:
        attributes = {attribute["Name"]: attribute["Value"] for attribute in user.get("Attributes", [])}
        if user["UserStatus"] == "CONFIRMED" and attributes.get("email_verified") == "true":
            result.append({"username": user["Username"], "email": attributes.get("email", "")})
    return {"users": result, "next": page.get("PaginationToken")}


def group_members(event):
    query = parse_qs(event.get("rawQueryString", ""), keep_blank_values=True)
    groups = query.get("group", [])
    tokens = query.get("token", [])
    if len(groups) != 1 or groups[0] not in GROUPS or len(tokens) > 1:
        raise ValueError("Invalid group or pagination token")
    arguments = {"GroupName": groups[0], "Limit": 60}
    if tokens and tokens[0]:
        arguments["NextToken"] = tokens[0]
    page = cognito_read("list_users_in_group", **arguments)
    members = []
    for user in page["Users"]:
        attributes = {attribute["Name"]: attribute["Value"] for attribute in user.get("Attributes", [])}
        members.append({
            "username": user["Username"], "email": attributes.get("email", ""),
            "status": user.get("UserStatus", "Unknown"),
        })
    return {"users": members, "next": page.get("NextToken")}


def change_group(payload, actor):
    username = payload.get("username")
    group = payload.get("group")
    action = payload.get("action")
    if not isinstance(username, str) or not username or len(username) > 128:
        raise ValueError("A valid username is required")
    if group not in GROUPS or action not in ("add", "remove"):
        raise ValueError("Invalid group or action")
    user = clients["us-east-1"].admin_get_user(UserPoolId=pool_id, Username=username)
    attributes = {attribute["Name"]: attribute["Value"] for attribute in user["UserAttributes"]}
    if user["UserStatus"] != "CONFIRMED" or attributes.get("email_verified") != "true":
        raise ValueError("Only confirmed users with verified email can be assigned to groups")
    operation = "admin_add_user_to_group" if action == "add" else "admin_remove_user_from_group"
    getattr(clients["us-east-1"], operation)(UserPoolId=pool_id, Username=user["Username"], GroupName=group)
    LOG.info("Group change actor=%s action=%s group=%s target=%s", actor, action, group, user["Username"])


def post_data(event):
    headers = {name.lower(): value for name, value in event.get("headers", {}).items()}
    if headers.get("origin") != ORIGIN or headers.get("content-type", "").split(";")[0] != "application/json":
        raise ValueError("Invalid request origin or content type")
    body = event.get("body") or ""
    if event.get("isBase64Encoded"):
        body = base64.b64decode(body, validate=True).decode()
    if len(body) > 16384:
        raise ValueError("Request too large")
    value = json.loads(body)
    if not isinstance(value, dict):
        raise ValueError("Invalid request")
    return value


def page(email=""):
    group_options = "".join(
        f"<option{' selected' if group == 'Dashboard' else ''}>{html.escape(group)}</option>"
        for group in sorted(GROUPS)
    )
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Manage IAM | 4n6ir.com</title>
<link rel="icon" href="https://cdn.4n6ir.com/favicon.ico" type="image/x-icon">
<style>
*{{box-sizing:border-box}}
body{{margin:0;padding:50px;background:#fff;color:#727272;font:14px/1.5 "Noto Sans","Helvetica Neue",Helvetica,Arial,sans-serif}}
.wrapper{{max-width:860px;min-height:calc(100vh - 100px);margin:auto;display:flex;flex-direction:column}}
.topbar{{display:flex;justify-content:flex-end;align-items:center;gap:12px;min-height:32px;margin-bottom:20px}}
.layout{{display:grid;grid-template-columns:270px minmax(0,500px);justify-content:space-between;gap:40px}}
.brand img{{display:block;width:270px;max-width:100%}}
main{{min-width:0;padding-bottom:50px}}
h1,h2,h3{{color:#393939;line-height:1.2}}
h1{{font-size:21px;margin:0 0 20px}}h2{{font-size:18px;margin:0 0 16px}}h3{{font-size:15px;margin:20px 0 10px}}
p{{margin:0 0 20px}}section{{margin-top:30px}}footer{{margin-top:auto}}
button,input,select{{font:inherit}}button{{cursor:pointer}}
button,input,select{{min-height:44px;border:1px solid #b9c5cc;border-radius:6px;padding:10px 12px}}
button{{background:#f8fafb;color:#267cb9}}button:hover{{background:#eef4f7}}
button:disabled{{opacity:.45;cursor:not-allowed}}button.primary{{background:#267cb9;border-color:#267cb9;color:#fff}}
.signout{{min-height:0;border:0;padding:0;background:none;color:#267cb9}}
.signout:hover{{background:none;color:#069;text-decoration:underline}}
button:focus-visible,input:focus-visible,select:focus-visible{{outline:2px solid #267cb9;outline-offset:3px}}
label{{display:block;color:#393939;font-weight:600;margin:0 0 12px}}
input,select{{display:block;width:100%;margin-top:8px;background:#fff;color:#393939;font-size:16px;font-weight:400}}
.actions{{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 16px}}
.views{{display:flex;flex-wrap:wrap;gap:8px;margin-top:24px}}
.views button[aria-pressed="true"]{{background:#267cb9;border-color:#267cb9;color:#fff}}
.hint{{font-size:13px}}.status{{overflow-wrap:anywhere}}.status:empty{{display:none}}
.notice{{padding:16px 20px;margin-bottom:16px;border:1px solid #d5e0e7;border-radius:8px;background:#f8fafb}}
.notice p{{margin:0}}
.result-card{{padding:16px;margin-top:16px;border:1px solid #d5e0e7;border-radius:8px;background:#f8fafb}}
.result-card h3{{margin-top:0}}.result-card h4{{color:#393939;margin:16px 0 8px}}
.result-card dl{{display:grid;grid-template-columns:1fr 1fr;gap:6px 12px;margin:0}}
.result-card dt{{font-weight:600;color:#393939}}.result-card dd{{margin:0;overflow-wrap:anywhere}}
.result-card li{{display:block}}.result-card p:last-child{{margin-bottom:0}}
ul{{list-style:none;padding:0;margin:0 0 16px;border-top:1px solid #e5e5e5}}
li{{display:flex;align-items:center;justify-content:space-between;gap:8px;overflow-wrap:anywhere;padding:6px 0;border-bottom:1px solid #e5e5e5}}
#users button{{text-align:left;overflow-wrap:anywhere}}
pre{{max-height:65vh;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;background:#f8fafb;border:1px solid #e5e5e5;border-radius:6px;padding:16px;font:13px/1.6 ui-monospace,SFMono-Regular,Menlo,monospace}}
pre:empty{{display:none}}.table-wrap{{overflow-x:auto}}
table{{border-collapse:collapse;width:100%;min-width:500px;text-align:left}}th,td{{padding:10px 8px;border-bottom:1px solid #e5e5e5;vertical-align:middle}}
th{{color:#393939}}td{{overflow-wrap:anywhere}}
.ip-actions{{display:flex;gap:8px;white-space:nowrap}}
.ip-actions button{{padding:8px 12px}}
.ip-actions .trust{{background:#edf7f1;border-color:#a6cfb5;color:#226b40}}
.ip-actions .trust:hover{{background:#dcefe3}}
@media(max-width:960px){{.layout{{grid-template-columns:1fr;gap:20px}}main{{border:solid #e5e5e5;border-width:1px 0;padding:20px 0;margin-bottom:20px}}}}
@media(max-width:480px){{body{{padding:15px}}.wrapper{{min-height:calc(100vh - 30px)}}.brand img{{margin:auto}}}}
</style></head>
<body><div class="wrapper">
<div class="topbar"><span>{html.escape(email)}</span><button class="signout" id="logout" type="button">Sign out</button></div>
<div class="layout"><header class="brand"><img src="https://cdn.4n6ir.com/uglygreen.png" alt="4n6ir logo"></header>
<main><h1>Manage IAM</h1><p>Changes apply to the primary user pool.</p>
<nav class="views" aria-label="Manage IAM views">
<button type="button" data-view="blocked-view" aria-controls="blocked-view" aria-pressed="false">Blocked</button>
<button type="button" data-view="group-view" aria-controls="group-view" aria-pressed="false">Groups</button>
<button type="button" data-view="health-view" aria-controls="health-view" aria-pressed="true">Health</button>
<button type="button" data-view="login-view" aria-controls="login-view" aria-pressed="false">Logins</button>
<button type="button" data-view="verified-view" aria-controls="verified-view" aria-pressed="false">Users</button>
</nav>
<p id="status" class="status" role="status" aria-live="polite"></p>
<section id="group-view" aria-labelledby="group-heading" hidden><h2 id="group-heading">Group membership</h2><form id="group">
<label>Cognito username or user ID<input name="username" maxlength="128" required></label>
<label>Group<select name="group">{group_options}</select></label>
<div class="actions"><button class="primary" name="action" value="add">Add</button>
<button name="action" value="remove">Remove</button></div></form>
<div class="actions"><button id="memberships" type="button">View users in selected group</button></div>
<p id="groups" class="status" role="status"></p><ul id="group-users"></ul>
<button id="more-members" type="button" hidden>Load more group users</button></section>
<section id="verified-view" aria-labelledby="verified-heading" hidden>
<h2 id="verified-heading">Confirmed users with verified email</h2>
<p class="hint">Select a user to manage their groups.</p><ul id="users"></ul>
<button id="more-users" type="button">Load users</button></section>
<section id="health-view" aria-labelledby="feedback-heading"><h2 id="feedback-heading">SES health and feedback (90 days)</h2>
<p class="hint">Counts and events are from a sample of at most 1,000 records per Region.</p>
<button id="feedback" type="button">Refresh SES feedback</button>
<div id="feedback-results" aria-live="polite"></div></section>
<section id="login-view" aria-labelledby="events-heading" hidden><h2 id="events-heading">Successful sign-ins</h2><form id="events">
<label>Cognito username or user ID<input name="username" maxlength="128" required></label>
<button type="submit">View recent sign-ins</button></form><div id="event-results" aria-live="polite"></div></section>
<section id="blocked-view" aria-labelledby="ips-heading" hidden><h2 id="ips-heading">IP Controls</h2>
<h3>Trusted IPs</h3><p class="hint">Trust expires after 30 days and excludes IPs from automatic blocking only. Other Cognito protections still apply.</p>
<ul id="trusted"></ul>
<h3>Blocked IPs</h3>
<div class="notice"><p>Recent unconfirmed signup IPs are blocked automatically for up to 30 days after
the latest evidence. An unconfirmed signup is not proof of abuse; shared IPs can affect legitimate users.</p></div>
<div class="actions"><button id="refresh" type="button">Refresh</button></div><p id="capacity" class="status"></p>
<div class="table-wrap"><table><thead><tr><th>Address</th><th>Blocked (UTC)</th><th>Expires (UTC)</th><th>Action</th></tr></thead>
<tbody id="ips"></tbody></table></div></section>
<noscript>JavaScript is required to use the dashboard and sign out.</noscript>
</main></div><footer><p>&copy; {max(2027, datetime.now(timezone.utc).year)} 4n6ir.com</p></footer></div>
<script src="/app.js" defer></script></body></html>"""


def handler(event, context):
    if event.get("action") == "reconcile" and "requestContext" not in event:
        count = ip_controls.reconcile(clients["us-east-1"], pool_id, state, evidence)
        LOG.info("Expired managed blocks removed=%s", count)
        return {"removed": count}
    try:
        method = event["requestContext"]["http"]["method"]
        path = event["rawPath"]
        if method == "GET" and path == "/login":
            return login()
        if method == "GET" and path == "/callback":
            return callback(event)
        identity = authenticate(event)
        actor = identity["sub"]
        if method == "GET" and path == "/":
            return response(200, page(identity.get("email", "")))
        if method == "GET" and path == "/app.js":
            return response(
                200, Path(__file__).with_name("app.js").read_text(),
                content_type="application/javascript; charset=utf-8",
            )
        if method == "GET" and path == "/api/overview":
            return json_response(200, overview())
        if method == "GET" and path == "/api/feedback":
            return json_response(200, feedback())
        if method == "GET" and path == "/api/users":
            return json_response(200, users(event))
        if method == "GET" and path == "/api/group-members":
            return json_response(200, group_members(event))
        if method == "POST":
            data = post_data(event)
            if path == "/logout":
                session = cookies(event)["__Host-session"]
                state.delete_item(Key={"collection": "all", "id": key("session", session)})
                client_id, _ = credentials()
                logout_url = f"{AUTH}/logout?" + urlencode({
                    "client_id": client_id, "logout_uri": f"{ORIGIN}/",
                })
                return response(
                    200, json.dumps({"logout_url": logout_url}),
                    content_type="application/json", cookies=[cookie("session", "", 0)],
                )
            if path == "/api/group":
                change_group(data, actor)
                return json_response(200, {"ok": True})
            if path == "/api/membership":
                username = data.get("username")
                if not isinstance(username, str) or not username or len(username) > 128:
                    raise ValueError("A valid username is required")
                return json_response(200, {"groups": group_names(username)})
            if path == "/api/events":
                return json_response(200, signin_events(data.get("username")))
            if path in ("/api/unblock", "/api/trust", "/api/untrust"):
                address = data.get("ip")
                if not isinstance(address, str):
                    raise ValueError("IP address required")
                action = {
                    "/api/unblock": ip_controls.unblock,
                    "/api/trust": ip_controls.trust,
                    "/api/untrust": ip_controls.untrust,
                }[path]
                action(clients["us-east-1"], pool_id, state, evidence, address)
                LOG.info("IP change actor=%s action=%s ip=%s", actor, path, address)
                return json_response(200, {"ok": True})
        return response(404, "Not found.")
    except AuthError as error:
        LOG.warning("Authentication failed: %s", error)
        if event.get("rawPath") == "/":
            return response(302, location="/login", cookies=[cookie("session", "", 0)])
        return json_response(401, {"error": "Sign in required."})
    except (ValueError, KeyError, TypeError) as error:
        LOG.warning("Invalid dashboard request: %s", type(error).__name__)
        return json_response(400, {"error": str(error)})
    except (ServiceError, BotoCoreError, ClientError, HTTPError, URLError, TimeoutError):
        LOG.exception("Dashboard service request failed")
        return json_response(503, {"error": "Service unavailable. Please try again."})
