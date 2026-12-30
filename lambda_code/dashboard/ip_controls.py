import ipaddress
import json
import time


def scan(table):
    last_key = None
    while True:
        request = {"ConsistentRead": True}
        if last_key:
            request["ExclusiveStartKey"] = last_key
        response = table.scan(**request)
        yield from response["Items"]
        last_key = response.get("LastEvaluatedKey")
        if not last_key:
            return


def recommendations(table, now=None):
    now = int(time.time()) if now is None else now
    result = {}
    for item in scan(table):
        if int(item["expires"]) <= now:
            continue
        seen = set()
        for event in json.loads(item["signup_events"]):
            address = event.get("EventContextData", {}).get("IpAddress")
            try:
                ip = ipaddress.ip_address(address)
            except ValueError:
                continue
            if not ip.is_global:
                continue
            seen.add(str(ip))
        for address in seen:
            summary = result.setdefault(address, {"count": 0, "last_expires": 0})
            summary["count"] += 1
            summary["last_expires"] = max(summary["last_expires"], int(item["expires"]))
    return result


def host_range(address):
    ip = ipaddress.ip_address(address)
    if not ip.is_global:
        raise ValueError("Only public IP addresses can be blocked")
    return f"{ip}/{ip.max_prefixlen}"


def read_risk(client, pool_id):
    return client.describe_risk_configuration(UserPoolId=pool_id)["RiskConfiguration"]


def set_blocked(client, pool_id, risk, blocked):
    exceptions = dict(risk.get("RiskExceptionConfiguration") or {})
    exceptions["BlockedIPRangeList"] = blocked
    request = {
        "UserPoolId": pool_id,
        "RiskExceptionConfiguration": exceptions,
    }
    for key in ("AccountTakeoverRiskConfiguration", "CompromisedCredentialsRiskConfiguration"):
        if key in risk:
            request[key] = risk[key]
    client.set_risk_configuration(**request)


def block(client, pool_id, state, evidence, address):
    cidr = host_range(address)
    address = cidr.split("/")[0]
    if address not in recommendations(evidence):
        raise ValueError("No current unverified signup evidence for this address")
    risk = read_risk(client, pool_id)
    exceptions = risk.get("RiskExceptionConfiguration") or {}
    blocked = exceptions.get("BlockedIPRangeList") or []
    ip = ipaddress.ip_address(address)
    for existing in blocked:
        if ip in ipaddress.ip_network(existing, strict=False):
            raise ValueError("This address is already blocked")
    for existing in exceptions.get("SkippedIPRangeList") or []:
        if ip in ipaddress.ip_network(existing, strict=False):
            raise ValueError("This address is covered by an allow exception")
    if len(blocked) >= 200:
        raise ValueError("Cognito's 200-range block list is full")
    state.put_item(
        Item={"id": f"block#{cidr}", "status": "pending"},
        ConditionExpression="attribute_not_exists(id)",
    )
    set_blocked(client, pool_id, risk, [*blocked, cidr])
    state.update_item(
        Key={"id": f"block#{cidr}"},
        UpdateExpression="SET #status = :active",
        ExpressionAttributeNames={"#status": "status"},
        ExpressionAttributeValues={":active": "active"},
    )


def unblock(client, pool_id, state, address):
    cidr = host_range(address)
    key = {"id": f"block#{cidr}"}
    item = state.get_item(Key=key, ConsistentRead=True).get("Item")
    if not item:
        raise ValueError("This address is not managed by the dashboard")
    state.update_item(
        Key=key,
        UpdateExpression="SET #status = :removing",
        ExpressionAttributeNames={"#status": "status"},
        ExpressionAttributeValues={":removing": "removing"},
    )
    risk = read_risk(client, pool_id)
    blocked = (risk.get("RiskExceptionConfiguration") or {}).get("BlockedIPRangeList") or []
    if cidr in blocked:
        set_blocked(client, pool_id, risk, [item for item in blocked if item != cidr])
    state.delete_item(Key=key)


def reconcile(client, pool_id, state, evidence):
    current = recommendations(evidence)
    risk = read_risk(client, pool_id)
    blocked = (risk.get("RiskExceptionConfiguration") or {}).get("BlockedIPRangeList") or []
    managed = [item for item in scan(state) if item["id"].startswith("block#")]
    remove = []
    restore = []
    for item in managed:
        cidr = item["id"][len("block#"):]
        address = cidr.split("/")[0]
        if cidr not in blocked:
            if item.get("status") == "active" and address in current:
                restore.append(cidr)
            else:
                state.delete_item(Key={"id": item["id"]})
        elif item.get("status") == "removing" or address not in current:
            remove.append(item["id"])
        elif item.get("status") == "pending":
            state.update_item(
                Key={"id": item["id"]},
                UpdateExpression="SET #status = :active",
                ExpressionAttributeNames={"#status": "status"},
                ExpressionAttributeValues={":active": "active"},
            )
    removed = {key[len("block#"):] for key in remove}
    updated = [cidr for cidr in blocked if cidr not in removed]
    allowed = (risk.get("RiskExceptionConfiguration") or {}).get("SkippedIPRangeList") or []
    for cidr in restore:
        address = ipaddress.ip_network(cidr).network_address
        if any(address in ipaddress.ip_network(item, strict=False) for item in allowed):
            raise ValueError(f"Cannot restore {cidr}: covered by an allow exception")
        if len(updated) >= 200:
            raise ValueError("Cannot restore managed blocks: Cognito's 200-range list is full")
        updated.append(cidr)
    if remove or restore:
        set_blocked(client, pool_id, risk, updated)
        for key in remove:
            state.delete_item(Key={"id": key})
    return len(remove)
