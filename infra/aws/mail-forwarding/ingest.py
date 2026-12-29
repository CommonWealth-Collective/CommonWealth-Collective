"""Ingest metadata from the exact-domain SES receipt rule into the durable queue."""
import json
import os
import re

DOMAIN = "commonwealthcollective.org"
GROUP = "cw-org-forwarding"
ID = re.compile(r"[A-Za-z0-9-]{1,128}\Z")

def valid_message_id(value):
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise ValueError("invalid inbound identifier")
    return value

def matched_recipients(receipt):
    recipients = receipt.get("recipients")
    if not isinstance(recipients, list):
        raise ValueError("missing receipt recipients")
    aliases = []
    for value in recipients:
        if not isinstance(value, str) or len(value) > 320 or any(ord(c) < 32 or ord(c) == 127 for c in value):
            continue
        local, sep, domain = value.rpartition("@")
        if sep and local and domain.lower() == DOMAIN:
            aliases.append(value)
    if not aliases:
        raise ValueError("no matching envelope recipient")
    return sorted(set(aliases))

def compact(event):
    for record in event["Records"]:
        if record.get("eventSource") != "aws:ses":
            raise ValueError("unexpected event")
        ses = record["ses"]
        mail, receipt = ses["mail"], ses["receipt"]
        yield {
            "v": 1,
            "id": valid_message_id(mail["messageId"]),
            "aliases": matched_recipients(receipt),
            "virus": receipt.get("virusVerdict", {}).get("status", "UNKNOWN"),
            "spam": receipt.get("spamVerdict", {}).get("status", "UNKNOWN"),
            "dmarc": receipt.get("dmarcVerdict", {}).get("status", "UNKNOWN"),
            "dkim": receipt.get("dkimVerdict", {}).get("status", "UNKNOWN"),
        }

def enqueue(event, sqs, queue_url):
    count = 0
    for item in compact(event):
        sqs.send_message(QueueUrl=queue_url, MessageBody=json.dumps(item, separators=(",", ":")),
                         MessageGroupId=GROUP, MessageDeduplicationId=item["id"])
        count += 1
    return {"queued": count}

def handler(event, context):
    import boto3
    try:
        return enqueue(event, boto3.client("sqs"), os.environ["WORK_QUEUE_URL"])
    except Exception:
        # Do not expose inbound headers or addresses through exception logging.
        raise RuntimeError("inbound queueing failed; event will retry") from None
