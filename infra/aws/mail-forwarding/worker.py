"""Forward archived SES mail. No untrusted recipient, header or key controls sending."""
import datetime as dt
import email.policy
from email.parser import BytesHeaderParser, BytesParser
import json
import os
import re
import time
from urllib.parse import quote

DOMAIN = "commonwealthcollective.org"
FROM = "forwarder@commonwealthcollective.org"
TO = "chase@ckcameron.net"
PREFIX = "org-mail/"
GROUP = "cw-org-forwarding"
MAX_FORWARD_BYTES = 20 * 1024 * 1024  # Conservative ceiling for forwarded MIME, below SESv2 40MB.
MAX_HEADERS = 256 * 1024
ID = re.compile(r"[A-Za-z0-9-]{1,128}\Z")
MAX_PREVIEW_CHARS = 16000
# Reserve conservative MIME/header/body overhead within the existing encoded ceiling.
MIME_OVERHEAD_BYTES = 128 * 1024

def safe_id(value):
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise ValueError("invalid archive identifier")
    return value

def aliases_for(item):
    aliases = item.get("aliases")
    if not isinstance(aliases, list) or not aliases:
        raise ValueError("missing alias")
    for alias in aliases:
        if not isinstance(alias, str) or len(alias) > 320 or any(ord(c) < 32 or ord(c) == 127 for c in alias):
            raise ValueError("invalid alias")
        local, sep, host = alias.rpartition("@")
        if not sep or not local or host.lower() != DOMAIN:
            raise ValueError("wrong alias domain")
    return sorted(set(aliases))

def clean_text(value, maximum=240):
    value = " ".join(str(value or "").split())
    return "".join(c for c in value if c.isprintable())[:maximum]

def parse_headers(raw):
    # Parse bounded headers for metadata. The complete original is attached unchanged.
    pos = raw.find(b"\r\n\r\n", 0, MAX_HEADERS)
    if pos >= 0:
        header, body = raw[:pos], raw[pos+4:]
    else:
        pos = raw.find(b"\n\n", 0, MAX_HEADERS)
        if pos < 0:
            return None, None
        header, body = raw[:pos], raw[pos+2:]
    try:
        parsed = BytesHeaderParser(policy=email.policy.default).parsebytes(header+b"\r\n\r\n")
        return parsed, body
    except Exception:
        return None, None

def single_address(headers, field):
    if headers is None:
        return None
    try:
        values = headers.get_all(field, [])
        if len(values) != 1 or values[0].defects:
            return None
        addresses = values[0].addresses
        if len(addresses) != 1:
            return None
        address = addresses[0].addr_spec
        if not address or len(address) > 320 or not address.isascii() or any(ord(c)<32 or ord(c)==127 for c in address):
            return None
        if not addresses[0].username or not addresses[0].domain:
            return None
        return address
    except (AttributeError, TypeError, ValueError):
        return None

def archive_url(bucket, key, region):
    # AWS console requires normal authentication/authorization. Never create a bearer URL.
    return "https://s3.console.aws.amazon.com/s3/object/" + quote(bucket, safe="") + "?region=" + quote(region, safe="") + "&prefix=" + quote(key, safe="")

def envelope(item, parsed=None):
    mid = safe_id(item["id"])
    aliases = aliases_for(item)
    # SESv2 Simple permits only bounded custom headers. Preserve the full alias
    # list in the text body; the header is informational, never used for routing.
    header_aliases = ", ".join(aliases)
    headers = [
        {"Name": "Auto-Submitted", "Value": "auto-generated"},
        {"Name": "X-CommonWealth-Forwarded-Archive-ID", "Value": mid},
    ]
    if header_aliases.isascii() and len(header_aliases) <= 800:
        headers.append({"Name": "X-CommonWealth-Envelope-Recipients", "Value": header_aliases})
    reply_to = single_address(parsed, "Reply-To") or single_address(parsed, "From")
    if reply_to and reply_to.lower() == FROM.lower():
        reply_to = None
    try:
        subj = clean_text(parsed.get("Subject") if parsed else "")
    except (TypeError, ValueError, UnicodeError):
        subj = ""
    alias = clean_text(aliases[0], 100)
    if len(aliases) > 1:
        alias += " +" + str(len(aliases)-1)
    spam = " [spam flagged]" if item.get("spam") == "FAIL" else ""
    simple = {"Headers": headers,
              "Subject": {"Data": f"[CW {alias}]{spam} {subj or '(no subject)'}", "Charset": "UTF-8"}}
    return simple, reply_to

def set_text(simple, content):
    simple["Body"] = {"Text": {"Data": content, "Charset": "UTF-8"}}

def notice(item, bucket, region, reason, parsed=None):
    simple, reply_to = envelope(item, parsed)
    set_text(simple,
        "A message addressed to CommonWealth Collective was archived in full but "
        "is not attached to this notification.\n\n"
        f"Reason: {reason}\n"
        "Envelope recipients: " + ", ".join(aliases_for(item)) + "\n"
        f"Archive reference: {PREFIX}{safe_id(item['id'])}\n"
        "Open this object using your authorized AWS account (not a public download):\n"
        + archive_url(bucket, PREFIX+safe_id(item["id"]), region) + "\n"
    )
    return simple, reply_to

def encoded_attachment_size(nbytes):
    # Base64 expands 3 bytes into 4; MIME's 76-char lines add CRLF.
    encoded = 4 * ((nbytes + 2) // 3)
    return encoded + 2 * ((encoded + 75) // 76) + MIME_OVERHEAD_BYTES

def plain_preview(raw):
    # get_body excludes attachments, prefers the actual inline text/plain part,
    # and does not render HTML. Malformed MIME/unknown encodings remain in .eml.
    try:
        message = BytesParser(policy=email.policy.default).parsebytes(raw)
        if message.defects:
            return ""
        part = message.get_body(preferencelist=("plain",))
        if part is None or part.defects or part.get_content_type() != "text/plain":
            return ""
        content = part.get_content()
        if not isinstance(content, str):
            return ""
        # Remove nonprintable control/format characters; retain line breaks/tabs.
        preview = "".join(c for c in content[:MAX_PREVIEW_CHARS] if c.isprintable() or c in "\n\t")
        if len(content)>MAX_PREVIEW_CHARS:
            preview += "\n\n[Preview truncated; complete original attached.]"
        return preview.strip()
    except Exception:
        # Email parser/content errors are untrusted and must never reach logs.
        return ""

def build_message(item, raw, bucket, region):
    aliases_for(item)
    safe_id(item["id"])
    parsed, _ = parse_headers(raw)
    if item.get("virus") != "PASS":
        simple, reply_to = notice(item, bucket, region, "malware scan did not pass; inspect the private archive cautiously.", parsed)
        return simple, reply_to, "scan_notice"
    if len(raw) > MAX_FORWARD_BYTES or encoded_attachment_size(len(raw)) > MAX_FORWARD_BYTES:
        simple, reply_to = notice(item, bucket, region, "message exceeds safe forwarding size.", parsed)
        return simple, reply_to, "size_notice"
    simple, reply_to = envelope(item, parsed)
    preview = plain_preview(raw)
    set_text(simple,
        "Forwarded message. The complete original, including all original headers and attachments, is attached as original.eml.\n"
        "Envelope recipients: " + ", ".join(aliases_for(item)) + "\n\n"
        + (preview if preview else "[No safe plain-text preview; open the attached original message.]") + "\n")
    # SESv2 Simple assembles the outer MIME, avoiding Raw's feedback/identity
    # alignment conflict. Byte-exact attachment of original allows re-parsing
    # complete nested MIME without reserializing or activating sender HTML.
    simple["Attachments"] = [{
        "RawContent": raw, "FileName": "original.eml",
        "ContentType": "application/octet-stream", "ContentDisposition": "ATTACHMENT",
        "ContentTransferEncoding": "BASE64",
    }]
    return simple, reply_to, "eml"

def recorded(table, message_id):
    return bool(table.get_item(Key={"MessageId":{"S":message_id}}, ConsistentRead=True).get("Item"))

def save_record(table, message_id, kind, sent_id=None):
    item = {"MessageId":{"S":message_id}, "Kind":{"S":kind},
            "RecordedAt":{"S":dt.datetime.now(dt.timezone.utc).isoformat()}}
    if sent_id:
        item["SesMessageId"] = {"S":sent_id}
    table.put_item(Item=item, ConditionExpression="attribute_not_exists(MessageId)")

def from_our_forwarder(item, parsed, table):
    # A re-entering, authenticated message signed by our forwarder and referring to
    # a previously processed archive ID is a loop, not another delivery.
    if not parsed or item.get("dkim") != "PASS" or item.get("dmarc") != "PASS":
        return False
    if (single_address(parsed,"From") or "").lower() != FROM.lower():
        return False
    marker = str(parsed.get("X-CommonWealth-Forwarded-Archive-ID",""))
    return bool(marker and ID.fullmatch(marker) and recorded(table, marker))

# Diagnostics contain only an enumerated stage, exception class and known AWS error
# code. Never log exception text, AWS Error.Message, request ID or email metadata.
STAGES = frozenset({"initialize", "batch_validation", "metadata_validation", "dedupe_read",
    "archive_get", "archive_read", "loop_check", "loop_marker_write", "mime_build",
    "send_pacing", "ses_send", "dedupe_write"})
SAFE_CLASS = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}\Z")
AWS_ERROR_CODES = frozenset({
    "AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "UnrecognizedClientException",
    "InvalidClientTokenId", "ExpiredToken", "ExpiredTokenException", "InvalidSignatureException",
    "SignatureDoesNotMatch", "InvalidAccessKeyId", "InvalidToken", "InvalidParameter", "InvalidParameterValue",
    "ValidationError", "ValidationException", "BadRequestException", "BadRequest", "MessageRejected",
    "MailFromDomainNotVerifiedException", "NotFoundException", "ResourceNotFoundException",
    "NoSuchKey", "NoSuchBucket", "NotFound", "NoSuchVersion", "InvalidObjectState",
    "AccountSuspendedException", "SendingPausedException", "ConfigurationSetDoesNotExist",
    "ConfigurationSetSendingPaused", "ConfigurationSetSendingPausedException",
    "TooManyRequestsException", "Throttling", "ThrottlingException", "ThrottledException",
    "LimitExceededException", "ServiceUnavailable", "ServiceUnavailableException", "InternalFailure",
    "InternalServerError", "InternalError", "SlowDown", "RequestTimeout",
    "ConditionalCheckFailedException", "ProvisionedThroughputExceededException",
    "TransactionConflictException", "RequestLimitExceeded", "KMSAccessDeniedException", "KMSDisabledException",
    "KMSInvalidStateException", "KMSNotFoundException", "KMSOptInRequired", "KMSThrottlingException",
})
# Parse only the bounded, structured AWS IAM denial sentence. Neither captures nor
# errors are returned verbatim: every displayed value is a constant enum.
SES_ARN_PREFIX = "arn:aws:ses:us-west-2:915361877680:"
SENDER_IDENTITY_ARN = SES_ARN_PREFIX+"identity/"+DOMAIN
FEEDBACK_IDENTITY_ARN = SES_ARN_PREFIX+"identity/"+TO
IAM_DENIAL = re.compile(
    r"\AUser:?[ \t]+arn:aws(?:-[a-z0-9-]+)?:(?:iam|sts)::[0-9]{12}:[^\s]{1,1024}"
    r"[ \t\r\n]+is not authorized to perform:?[ \t\r\n]+([A-Za-z0-9:_-]{1,100})"
    r"(?:[ \t\r\n]+on resource:?[ \t\r\n]+([^\s]{1,1024}))?(?=\s|\Z)"
)
SAFE_CONFIGURATION = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
OTHER_SES_IDENTITY = re.compile(r"arn:aws(?:-[a-z0-9-]+)?:ses:[a-z0-9-]+:[0-9]{12}:identity/[^\s]+\Z")
def classify_iam_denial(message, configuration=None):
    action, resource, reason = "unknown", "unknown", "unknown"
    if not isinstance(message, str):
        return action, resource, reason
    # Never process unbounded text or non-whitespace control characters.
    # AWS IAM examples can contain line breaks between the action and resource.
    if len(message) > 8192 or any((ord(c) < 32 and c not in "\t\r\n") or ord(c) == 127 for c in message):
        return action, resource, reason
    match = IAM_DENIAL.match(message)
    if not match:
        return action, resource, reason
    action = {"ses:SendEmail":"SendEmail", "ses:SendRawEmail":"SendRawEmail"}.get(match.group(1),"unknown")
    arn = match.group(2)
    known = {
        SES_ARN_PREFIX+"identity/"+DOMAIN: "verified_domain",
        SES_ARN_PREFIX+"identity/"+FROM: "fixed_sender",
        SES_ARN_PREFIX+"identity/"+TO: "fixed_recipient",
    }
    if isinstance(configuration,str) and SAFE_CONFIGURATION.fullmatch(configuration):
        known[SES_ARN_PREFIX+"configuration-set/"+configuration]="exact_configuration_set"
    if arn in known:
        resource = known[arn]
    elif arn and OTHER_SES_IDENTITY.fullmatch(arn):
        resource = "other_identity"
    tail = " ".join(message[match.end():].split())
    # AWS IAM documents these specific denial reasons. Avoid guessing when absent.
    if re.search(r"\bwith an explicit deny in (?:an?|the) (?:identity-based policy|resource-based policy|service control policy|resource control policy|VPC endpoint policy|permissions boundary|session policy|role trust policy)\b",tail):
        reason = "explicit_deny"
    elif re.search(r"\bbecause no identity-based policy allows the ses:(?:SendEmail|SendRawEmail) action\b",tail):
        reason = "no_identity_policy"
    return action, resource, reason

class ForwardFailure(RuntimeError):
    def __init__(self, stage, error, configuration=None):
        self.stage = stage if stage in STAGES else "unknown"
        name = type(error).__name__
        self.error_class = name if SAFE_CLASS.fullmatch(name) else "UnknownError"
        response = getattr(error, "response", None)
        code = response.get("Error", {}).get("Code") if isinstance(response, dict) and isinstance(response.get("Error"), dict) else None
        self.aws_code = code if isinstance(code, str) and code in AWS_ERROR_CODES else ("UnknownAwsCode" if code is not None else "none")
        self.iam = None
        if self.stage == "ses_send" and self.aws_code in {"AccessDenied","AccessDeniedException","UnauthorizedOperation"}:
            # The original message is inspected in memory only. Do not retain it.
            message = response["Error"].get("Message")
            self.iam = classify_iam_denial(message, configuration)
        super().__init__("forwarding failed")
    def diagnostic(self):
        result = f"forward_failed stage={self.stage} exception={self.error_class} aws_code={self.aws_code}"
        if self.iam is not None:
            action, resource, reason = self.iam
            result += f" iam_action={action} iam_resource={resource} iam_reason={reason}"
        return result

def recipient_groups(item, override_alias="", override_destination=""):
    """Route only trusted SES envelope aliases; never use message To/Cc headers."""
    if bool(override_alias) != bool(override_destination):
        raise ValueError("incomplete alternate route")
    groups = {}
    for alias in aliases_for(item):
        destination = override_destination if override_alias and alias.lower() == override_alias.lower() else TO
        groups.setdefault(destination, []).append(alias)
    return groups

def process(item, s3, ses, table, bucket, region, configuration, sleeper=time.sleep,
            override_alias="", override_destination=""):
    stage = "metadata_validation"
    try:
        if item.get("v") != 1:
            raise ValueError("unsupported message metadata")
        mid = safe_id(item["id"])
        groups = recipient_groups(item, override_alias, override_destination)
        stage = "dedupe_read"
        if recorded(table, mid):
            return "duplicate"
        key = PREFIX+mid
        # Read at most the conservative MIME cap + 1; for large objects use just headers.
        stage = "archive_get"
        response = s3.get_object(Bucket=bucket, Key=key)
        stage = "archive_read"
        reader = response["Body"]
        try:
            raw = reader.read(min(int(response["ContentLength"]), MAX_FORWARD_BYTES+1))
            if not raw or len(raw) != min(int(response["ContentLength"]), MAX_FORWARD_BYTES+1):
                raise RuntimeError("short archive read")
        finally:
            reader.close()
        stage = "loop_check"
        parsed, _ = parse_headers(raw)
        if from_our_forwarder(item, parsed, table):
            stage = "loop_marker_write"
            save_record(table, mid, "loop_archived")
            print("loop_archived")  # operational count only; never message contents
            return "loop_archived"
        # For a message addressed to multiple routes, send distinct envelopes.
        # Per-route markers let us retry only the failed route. Preserve the legacy
        # inbound-ID marker for old deliveries, reconciliation and loop detection.
        for destination, aliases in groups.items():
            route_id = mid if len(groups) == 1 else mid + (":default" if destination == TO else ":override")
            stage = "dedupe_read"
            if route_id != mid and recorded(table, route_id):
                continue
            stage = "mime_build"
            simple, reply_to, kind = build_message(dict(item, aliases=aliases), raw, bucket, region)
            stage = "send_pacing"
            sleeper(1.1)
            stage = "ses_send"
            result = ses.send_email(FromEmailAddress=FROM, Destination={"ToAddresses":[destination]},
                FromEmailAddressIdentityArn=SENDER_IDENTITY_ARN,
                FeedbackForwardingEmailAddress=destination,
                FeedbackForwardingEmailAddressIdentityArn=SES_ARN_PREFIX+"identity/"+destination,
                Content={"Simple":simple},
                **({"ReplyToAddresses":[reply_to]} if reply_to else {}),
                ConfigurationSetName=configuration,
                EmailTags=[{"Name":"ForwardingRule","Value":"cw-org"},{"Name":"ArchiveId","Value":mid}])
            # SES lacks an idempotency token; a crash after acceptance but before
            # recording can duplicate a message. Prefer retry to silent loss.
            stage = "dedupe_write"
            save_record(table, route_id, kind, result["MessageId"])
        if len(groups) > 1:
            stage = "dedupe_write"
            save_record(table, mid, "multi_route")
            return "multi_route"
        return kind
    except Exception as error:
        raise ForwardFailure(stage, error, configuration) from None

class BoundTable:
    def __init__(self, client, table_name):
        self.client, self.table_name = client, table_name
    def get_item(self, **kw):
        return self.client.get_item(TableName=self.table_name, **kw)
    def put_item(self, **kw):
        return self.client.put_item(TableName=self.table_name, **kw)

def process_batch(event, s3, ses, table, bucket, region, configuration, sleeper=time.sleep,
                  override_alias="", override_destination=""):
    failures = []
    records = event["Records"]
    for index, record in enumerate(records):
        try:
            if record.get("eventSource") != "aws:sqs" or record.get("attributes",{}).get("MessageGroupId") != GROUP:
                raise ValueError("unexpected source or FIFO group")
            process(json.loads(record["body"]), s3, ses, table, bucket, region, configuration, sleeper,
                    override_alias, override_destination)
        except Exception as error:
            # Preserve FIFO ordering by returning failed and unprocessed items.
            failure = error if isinstance(error, ForwardFailure) else ForwardFailure("batch_validation", error)
            print(failure.diagnostic())
            failures.extend({"itemIdentifier":remaining["messageId"]} for remaining in records[index:])
            break
    return {"batchItemFailures":failures}

def handler(event, context):
    try:
        import boto3
        from botocore.config import Config
        # Avoid hidden retries around non-idempotent SES SendEmail; SQS owns retries.
        config = Config(retries={"mode":"standard","total_max_attempts":1}, connect_timeout=5, read_timeout=15)
        s3, ses = boto3.client("s3"), boto3.client("sesv2", config=config)
        table = BoundTable(boto3.client("dynamodb"), os.environ["DEDUPE_TABLE"])
        bucket, region, configuration = os.environ["ARCHIVE_BUCKET"], os.environ["AWS_REGION"], os.environ["CONFIGURATION_SET"]
    except Exception as error:
        print(ForwardFailure("initialize", error).diagnostic())
        raise RuntimeError("forwarding initialization failed") from None
    return process_batch(event, s3, ses, table, bucket, region, configuration,
                         override_alias=os.environ.get("OVERRIDE_ALIAS",""),
                         override_destination=os.environ.get("OVERRIDE_DESTINATION",""))
