import json
import logging
import os
from datetime import datetime, timezone

import boto3

table = boto3.resource("dynamodb").Table(os.environ["FEEDBACK_TABLE"])
logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)


def handler(event, context):
    for record in event["Records"]:
        message = json.loads(record["body"])
        detail = message["detail"]
        event_type = detail["eventType"]
        if event_type == "Bounce":
            payload = detail["bounce"]
            addresses = [recipient["emailAddress"] for recipient in payload["bouncedRecipients"]]
            subtype = payload["bounceType"] + "/" + payload["bounceSubType"]
        elif event_type == "Complaint":
            payload = detail["complaint"]
            addresses = [recipient["emailAddress"] for recipient in payload["complainedRecipients"]]
            subtype = payload.get("complaintFeedbackType", "unknown")
        elif event_type == "Reject":
            payload = detail["reject"]
            addresses = detail["mail"]["destination"]
            subtype = payload["reason"]
        elif event_type == "DeliveryDelay":
            payload = detail["deliveryDelay"]
            addresses = [recipient["emailAddress"] for recipient in payload["delayedRecipients"]]
            subtype = payload["delayType"]
        else:
            raise ValueError(f"Unexpected SES event type: {event_type}")
        timestamp = datetime.fromisoformat(message["time"].replace("Z", "+00:00"))
        table.put_item(Item={
            "collection": "all",
            "event_id": message["id"],
            "event_type": event_type,
            "subtype": subtype,
            "recipients": addresses,
            "message_id": detail["mail"]["messageId"],
            "region": message["region"],
            "occurred_at": timestamp.astimezone(timezone.utc).isoformat(),
            "expires": int(timestamp.timestamp()) + 90 * 24 * 60 * 60,
        })
    logger.info("Processed %s SES feedback records", len(event["Records"]))
