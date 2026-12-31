import ipaddress
import json
import time

TRUST_SECONDS = 30 * 24 * 60 * 60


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


def active_trusts(state, items, now):
    trusted = {}
    for item in items:
        if not item["id"].startswith("trust#"):
            continue
        if "expires" not in item:
            item = state.update_item(
                Key={"id": item["id"]},
                UpdateExpression="SET expires = if_not_exists(expires, :expires)",
                ConditionExpression="attribute_exists(id)",
                ExpressionAttributeValues={":expires": now + TRUST_SECONDS},
                ReturnValues="ALL_NEW",
            )["Attributes"]
        if int(item["expires"]) > now:
            trusted[item["id"][6:]] = int(item["expires"])
    return trusted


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
            recorded = int(item.get(
                "recorded_at_ns",
                int(item.get("recorded_at", int(item["expires"]) - 30 * 24 * 60 * 60)) * 1_000_000_000,
            ))
            summary = result.setdefault(address, {"count": 0, "last_expires": 0, "last_seen": 0})
            summary["count"] += 1
            summary["last_expires"] = max(summary["last_expires"], int(item["expires"]))
            summary["last_seen"] = max(summary["last_seen"], recorded)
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


def unblock(client, pool_id, state, evidence, address):
    cidr = host_range(address)
    risk = read_risk(client, pool_id)
    blocked = (risk.get("RiskExceptionConfiguration") or {}).get("BlockedIPRangeList") or []
    if cidr not in blocked:
        raise ValueError("This address is not blocked as an individual IP")
    current = recommendations(evidence)
    summary = current.get(cidr.split("/")[0])
    state.put_item(Item={
        "id": f"block#{cidr}", "status": "suppressed",
        "last_seen": summary["last_seen"] if summary else 0,
        "expires": summary["last_expires"] if summary else int(time.time()) + 30 * 24 * 60 * 60,
    })
    reconcile(client, pool_id, state, evidence)


def trust(client, pool_id, state, evidence, address):
    cidr = host_range(address)
    item = state.get_item(Key={"id": f"block#{cidr}"}, ConsistentRead=True).get("Item")
    if not item or item.get("status") not in ("active", "pending"):
        raise ValueError("Only dashboard-managed blocks can be trusted")
    state.put_item(Item={"id": f"trust#{cidr}", "expires": int(time.time()) + TRUST_SECONDS})
    reconcile(client, pool_id, state, evidence)


def untrust(client, pool_id, state, evidence, address):
    cidr = host_range(address)
    key = {"id": f"trust#{cidr}"}
    if not state.get_item(Key=key, ConsistentRead=True).get("Item"):
        raise ValueError("This address is not trusted")
    state.delete_item(Key=key)
    reconcile(client, pool_id, state, evidence)


def reconcile(client, pool_id, state, evidence):
    current = recommendations(evidence)
    risk = read_risk(client, pool_id)
    exceptions = risk.get("RiskExceptionConfiguration") or {}
    blocked = exceptions.get("BlockedIPRangeList") or []
    allowed = [ipaddress.ip_network(item, strict=False) for item in exceptions.get("SkippedIPRangeList") or []]
    items = list(scan(state))
    records = {item["id"][6:]: item for item in items if item["id"].startswith("block#")}
    trusted = active_trusts(state, items, int(time.time()))
    suppressed = {}
    for cidr, item in records.items():
        if item.get("status") == "removing":
            summary = current.get(cidr.split("/")[0])
            item = {
                "id": item["id"], "status": "suppressed",
                "last_seen": summary["last_seen"] if summary else 0,
                "expires": summary["last_expires"] if summary else int(time.time()) + 30 * 24 * 60 * 60,
            }
            state.put_item(Item=item)
            records[cidr] = item
        if item.get("status") == "suppressed":
            summary = current.get(cidr.split("/")[0])
            if not summary or summary["last_seen"] <= int(item["last_seen"]):
                suppressed[cidr] = ipaddress.ip_network(cidr).network_address

    candidates = []
    for address, item in sorted(current.items(), key=lambda pair: (-pair[1]["last_seen"], pair[0])):
        cidr = host_range(address)
        ip = ipaddress.ip_address(address)
        if cidr not in trusted and cidr not in suppressed and not any(ip in network for network in allowed):
            candidates.append(cidr)
    selected = candidates[:200]
    external = [
        cidr for cidr in blocked
        if cidr not in records and cidr not in selected
        and not any(address in ipaddress.ip_network(cidr, strict=False) for address in suppressed.values())
    ]
    updated = selected + external[:200 - len(selected)]

    new_blocks = set(selected) - set(blocked)
    for cidr in selected:
        if cidr not in records or records[cidr].get("status") != "active":
            state.put_item(Item={"id": f"block#{cidr}", "status": "pending"})
    if set(updated) != set(blocked):
        set_blocked(client, pool_id, risk, updated)
    for cidr in selected:
        if cidr in new_blocks:
            state.update_item(
                Key={"id": f"block#{cidr}"}, UpdateExpression="SET #status = :active, blocked_at = :now",
                ExpressionAttributeNames={"#status": "status"},
                ExpressionAttributeValues={":active": "active", ":now": int(time.time())},
            )
        elif cidr not in records or records[cidr].get("status") != "active":
            state.update_item(
                Key={"id": f"block#{cidr}"}, UpdateExpression="SET #status = :active",
                ExpressionAttributeNames={"#status": "status"}, ExpressionAttributeValues={":active": "active"},
            )
    for cidr, item in records.items():
        if cidr not in selected and item.get("status") != "suppressed":
            state.delete_item(Key={"id": item["id"]})
    return len(set(blocked) - set(updated))
