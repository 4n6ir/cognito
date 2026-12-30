import json
import logging
import os
import time

import boto3
from botocore.config import Config

config = Config(retries={"mode": "standard", "max_attempts": 8})
client = boto3.client("cognito-idp", config=config)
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
        try:
            client.admin_disable_user(UserPoolId=pool_id, Username=username)
            recorded_at = int(time.time())
            attributes = {
                attribute["Name"]: attribute["Value"]
                for attribute in user["Attributes"]
            }
            events = list(signup_events(pool_id, username))
            item = {
                "account_id": attributes["sub"],
                "username": username,
                "recorded_at": recorded_at,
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
    return {"deleted": deleted}
