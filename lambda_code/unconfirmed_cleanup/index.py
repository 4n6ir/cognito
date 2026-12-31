import json
import logging
import os
import time
from datetime import datetime, timedelta, timezone

import boto3
from botocore.config import Config

config = Config(retries={"mode": "standard", "max_attempts": 8})
client = boto3.client("cognito-idp", config=config)
eventbridge = boto3.client("events", region_name="us-east-2", config=config)
table = boto3.resource("dynamodb", config=config).Table(os.environ["THREAT_TABLE"])
logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)


def signup_events(pool_id, username):
    token = None
    while True:
        request = {"UserPoolId": pool_id, "Username": username}
        if token:
            request["NextToken"] = token
        response = client.admin_list_user_auth_events(**request)
        for event in response["AuthEvents"]:
            if event.get("EventType") == "SignUp":
                yield event
        token = response.get("NextToken")
        if not token:
            return


def handler(event, context):
    pool_id = os.environ["USER_POOL_ID"]
    cutoff = datetime.now(timezone.utc) - timedelta(hours=1)
    users = [
        user
        for page in client.get_paginator("list_users").paginate(
            UserPoolId=pool_id, Filter='cognito:user_status = "UNCONFIRMED"'
        )
        for user in page["Users"]
        if user["UserStatus"] == "UNCONFIRMED"
    ]
    deleted = 0
    for user in users:
        username = user["Username"]
        created = user.get("UserCreateDate")
        if not isinstance(created, datetime) or created.tzinfo is None or created.utcoffset() is None:
            logger.warning("Skipping unconfirmed user with missing or invalid creation date: %s", username)
            continue
        if created > cutoff:
            continue
        try:
            client.admin_disable_user(UserPoolId=pool_id, Username=username)
            recorded_at_ns = time.time_ns()
            recorded_at = recorded_at_ns // 1_000_000_000
            attributes = {
                attribute["Name"]: attribute["Value"]
                for attribute in user["Attributes"]
            }
            events = list(signup_events(pool_id, username))
            item = {
                "collection": "all",
                "account_id": attributes["sub"],
                "username": username,
                "recorded_at": recorded_at,
                "recorded_at_ns": recorded_at_ns,
                "expires": recorded_at + 30 * 24 * 60 * 60,
                "signup_events": json.dumps(events, default=str),
            }
            if "email" in attributes:
                item["email"] = attributes["email"]
            table.put_item(Item=item)
            client.admin_delete_user(UserPoolId=pool_id, Username=username)
        except client.exceptions.UserNotFoundException:
            logger.info("Skipped an already deleted user")
            continue
        deleted += 1
    logger.info("Deleted %s unconfirmed users", deleted)
    result = eventbridge.put_events(Entries=[{
        "Source": "cognito.unconfirmed-cleanup",
        "DetailType": "Unconfirmed cleanup completed",
        "Detail": "{}",
        "EventBusName": "default",
    }])
    if result["FailedEntryCount"]:
        raise RuntimeError("Could not request IP block reconciliation")
    return {"deleted": deleted}
