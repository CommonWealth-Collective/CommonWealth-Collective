import email.policy
from email.parser import BytesParser
from email.message import EmailMessage
import io
import json
import unittest
from unittest.mock import Mock, patch
import ingest, worker

ITEM={"v":1,"id":"inbound123","aliases":["nobody@commonwealthcollective.org","bcc@COMMONWEALTHCOLLECTIVE.ORG"],
      "virus":"PASS","spam":"PASS","dkim":"PASS","dmarc":"PASS"}
BUCKET="cw-inbound-915361877680-us-west-2"
REGION="us-west-2"
def sample():
    m=EmailMessage(policy=email.policy.SMTP)
    m["From"]="Original Sender <sender@example.org>"
    m["To"]="untrusted@example.org"
    m["Cc"]="untrusted2@example.org"
    m["Bcc"]="untrusted3@example.org"
    m["Reply-To"]="reply@example.net"
    m["Subject"]="Suspect invoice from account"
    m["X-SES-SOURCE-ARN"]="arn:aws:ses:evil"
    m["X-SES-FROM-ARN"]="arn:aws:ses:evil"
    m["DKIM-Signature"]="invalid"
    m.set_content("Hello. Here is the invoice.")
    m.add_attachment(b"\x00\x80\xffbinary attachment",maintype="application",subtype="octet-stream",filename="test.bin")
    return m.as_bytes()
def parsed(raw): return BytesParser(policy=email.policy.default).parsebytes(raw)

class FakeTable:
    def __init__(self): self.data={}
    def get_item(self,Key,ConsistentRead): return {"Item":self.data.get(Key["MessageId"]["S"])}
    def put_item(self,Item,ConditionExpression):
        key=Item["MessageId"]["S"]
        if key in self.data: raise RuntimeError("duplicate marker")
        self.data[key]=Item

class TestIngest(unittest.TestCase):
    def event(self):
        return {"Records":[{"eventSource":"aws:ses","ses":{"mail":{"messageId":"message1","destination":["other@example.net"]},
            "receipt":{"recipients":["BCC@commonwealthcollective.org","wrong@commonwealthcollective.org.evil",
                "other@example.net","BCC@commonwealthcollective.org"],"virusVerdict":{"status":"PASS"}}}}]}
    def test_envelope_only(self):
        compact=list(ingest.compact(self.event()))
        self.assertEqual(compact[0]["aliases"],["BCC@commonwealthcollective.org"])
        self.assertNotIn("destination",compact[0])
    def test_enqueue(self):
        sqs=Mock()
        self.assertEqual(ingest.enqueue(self.event(),sqs,"queue"),{"queued":1})
        self.assertEqual(json.loads(sqs.send_message.call_args.kwargs["MessageBody"])["id"],"message1")
        self.assertEqual(sqs.send_message.call_args.kwargs["MessageGroupId"],worker.GROUP)
        self.assertEqual(sqs.send_message.call_args.kwargs["MessageDeduplicationId"],"message1")
    def test_bad_identifier(self):
        event=self.event()
        event["Records"][0]["ses"]["mail"]["messageId"]="../old"
        with self.assertRaises(ValueError): list(ingest.compact(event))
    def test_no_org(self):
        event=self.event()
        event["Records"][0]["ses"]["receipt"]["recipients"]=["person@commonwealthcollective.org.evil"]
        with self.assertRaises(ValueError): list(ingest.compact(event))

class TestMime(unittest.TestCase):
    def test_preserve_exact_original_and_safe_outer_fields(self):
        raw=sample()
        simple,reply,kind=worker.build_message(ITEM,raw,BUCKET,REGION)
        self.assertEqual(kind,"eml")
        self.assertEqual(reply,"reply@example.net")
        self.assertEqual(set(simple),{"Headers","Subject","Body","Attachments"})
        self.assertEqual(simple["Attachments"],[{
            "RawContent":raw,"FileName":"original.eml","ContentType":"application/octet-stream",
            "ContentDisposition":"ATTACHMENT","ContentTransferEncoding":"BASE64"}])
        headers={h["Name"]:h["Value"] for h in simple["Headers"]}
        self.assertEqual(set(headers),{"Auto-Submitted","X-CommonWealth-Forwarded-Archive-ID","X-CommonWealth-Envelope-Recipients"})
        self.assertEqual(headers["X-CommonWealth-Forwarded-Archive-ID"],"inbound123")
        self.assertIn("bcc@COMMONWEALTHCOLLECTIVE.ORG",headers["X-CommonWealth-Envelope-Recipients"])
        self.assertIn("Hello. Here is the invoice.",simple["Body"]["Text"]["Data"])
        self.assertIn("Suspect invoice from account",simple["Subject"]["Data"])
        self.assertEqual(list(parsed(simple["Attachments"][0]["RawContent"]).iter_attachments())[0].get_payload(decode=True),
                         b"\x00\x80\xffbinary attachment")
    def test_malformed_archive_exact(self):
        raw=b"Malformed header\r\n\r\n\xff\x00"
        simple,reply,kind=worker.build_message(ITEM,raw,BUCKET,REGION)
        self.assertEqual(kind,"eml")
        self.assertEqual(simple["Attachments"][0]["RawContent"],raw)
        self.assertIn("No safe plain-text preview",simple["Body"]["Text"]["Data"])
        self.assertIsNone(reply)
    def test_8bit(self):
        raw=b"From: send@example.net\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n\xc3\xa9\r\n"
        simple,reply,kind=worker.build_message(ITEM,raw,BUCKET,REGION)
        self.assertEqual(kind,"eml")
        self.assertEqual(simple["Attachments"][0]["RawContent"],raw)
        self.assertIn("é",simple["Body"]["Text"]["Data"])
        self.assertEqual(reply,"send@example.net")
    def test_nested_alternative_and_html_not_rendered(self):
        message=EmailMessage(policy=email.policy.SMTP)
        message["From"]="sender@example.net"
        message["Subject"]="original"
        message.set_content("Readable primary text")
        message.add_alternative("<script>active secret</script><p>HTML only markup</p>",subtype="html")
        nested=EmailMessage(policy=email.policy.SMTP)
        nested["From"]="nested@example.net"
        nested.set_content("Nested attachment private body")
        message.add_attachment(nested,filename="nested.eml")
        raw=message.as_bytes()
        simple,reply,kind=worker.build_message(ITEM,raw,BUCKET,REGION)
        body=simple["Body"]["Text"]["Data"]
        self.assertIn("Readable primary text",body)
        self.assertNotIn("active secret",body)
        self.assertNotIn("Nested attachment private body",body)
        self.assertNotIn("Html",simple["Body"])
        self.assertEqual(simple["Attachments"][0]["RawContent"],raw)
    def test_html_only_and_attached_plain_not_previewed(self):
        message=EmailMessage(policy=email.policy.SMTP)
        message.set_content("<img src='https://evil.invalid/'>Hidden HTML<script>secret</script>",subtype="html")
        message.add_attachment("not body",filename="body.txt")
        raw=message.as_bytes()
        simple,_,_=worker.build_message(ITEM,raw,BUCKET,REGION)
        body=simple["Body"]["Text"]["Data"]
        self.assertIn("No safe plain-text preview",body)
        self.assertNotIn("evil.invalid",body)
        self.assertNotIn("not body",body)
        self.assertEqual(simple["Attachments"][0]["RawContent"],raw)
    def test_preview_bounded_and_controls_removed(self):
        message=EmailMessage(policy=email.policy.SMTP)
        message.set_content("A\x1b\u202e"+("x"*(worker.MAX_PREVIEW_CHARS+30)))
        raw=message.as_bytes()
        simple,_,_=worker.build_message(ITEM,raw,BUCKET,REGION)
        body=simple["Body"]["Text"]["Data"]
        self.assertNotIn("\x1b",body)
        self.assertNotIn("\u202e",body)
        self.assertIn("Preview truncated",body)
        self.assertLess(len(body),worker.MAX_PREVIEW_CHARS+1000)
        self.assertEqual(simple["Attachments"][0]["RawContent"],raw)
    def test_large_alias_metadata_preserved_in_body(self):
        aliases=[str(i)+"x"*100+"@commonwealthcollective.org" for i in range(15)]
        simple,_,_=worker.build_message(dict(ITEM,aliases=aliases),sample(),BUCKET,REGION)
        self.assertNotIn("X-CommonWealth-Envelope-Recipients",[h["Name"] for h in simple["Headers"]])
        self.assertTrue(all(a in simple["Body"]["Text"]["Data"] for a in aliases))
    def test_oversize_notice(self):
        with patch.object(worker,"MAX_FORWARD_BYTES",512):
            simple,reply,kind=worker.build_message(ITEM,sample(),BUCKET,REGION)
        self.assertEqual(kind,"size_notice")
        body=simple["Body"]["Text"]["Data"]
        self.assertIn("https://s3.console.aws.amazon.com/s3/object/",body)
        self.assertIn("org-mail/inbound123",body)
        self.assertNotIn("X-Amz-Signature",body)
        self.assertNotIn("Attachments",simple)
    def test_encoded_size_limit(self):
        raw=sample()
        with patch.object(worker,"MAX_FORWARD_BYTES",len(raw)+1):
            simple,_,kind=worker.build_message(ITEM,raw,BUCKET,REGION)
        self.assertEqual(kind,"size_notice")
        self.assertNotIn("Attachments",simple)
    def test_virus_alert_only(self):
        simple,_,kind=worker.build_message(dict(ITEM,virus="FAIL"),sample(),BUCKET,REGION)
        self.assertEqual(kind,"scan_notice")
        self.assertNotIn("Attachments",simple)
        self.assertNotIn("Hello. Here is the invoice.",simple["Body"]["Text"]["Data"])
    def test_bad_alias(self):
        for a in ["a@org.test", "a@commonwealthcollective.org\nBcc: x@evil.test","../../a"]:
            with self.subTest(a=a),self.assertRaises(ValueError):
                worker.build_message(dict(ITEM,aliases=[a]),sample(),BUCKET,REGION)
    def test_address_fallback(self):
        raw=b"From: sender@example.net\r\nReply-To: a@example.org,b@example.org\r\n\r\nbody\r\n"
        simple,reply,kind=worker.build_message(ITEM,raw,BUCKET,REGION)
        self.assertEqual(reply,"sender@example.net")
    def test_spam_not_discarded(self):
        simple,reply,kind=worker.build_message(dict(ITEM,spam="FAIL"),sample(),BUCKET,REGION)
        self.assertEqual(kind,"eml")
        self.assertIn("[spam flagged]",simple["Subject"]["Data"])

class TestWorker(unittest.TestCase):
    def setUp(self):
        self.s3=Mock()
        raw=sample()
        self.s3.get_object.side_effect=lambda **kw:{"Body":io.BytesIO(raw),"ContentLength":len(raw)}
        self.ses=Mock()
        self.ses.send_email.return_value={"MessageId":"ses-out-1"}
        self.table=FakeTable()
        self.sleeper=Mock()
    def process(self,item=ITEM):
        return worker.process(item,self.s3,self.ses,self.table,BUCKET,REGION,"cfg",self.sleeper)
    def test_fixed_addresses_dedupe(self):
        self.assertEqual(self.process(),"eml")
        self.assertEqual(self.process(),"duplicate")
        self.s3.get_object.assert_called_once_with(Bucket=BUCKET,Key="org-mail/inbound123")
        call=self.ses.send_email.call_args.kwargs
        self.assertEqual(call["FromEmailAddress"],worker.FROM)
        self.assertEqual(call["Destination"],{"ToAddresses":[worker.TO]})
        self.assertEqual(call["FeedbackForwardingEmailAddress"],worker.TO)
        self.assertEqual(call["FromEmailAddressIdentityArn"],"arn:aws:ses:us-west-2:915361877680:identity/commonwealthcollective.org")
        self.assertEqual(call["FeedbackForwardingEmailAddressIdentityArn"],"arn:aws:ses:us-west-2:915361877680:identity/chase@ckcameron.net")
        self.assertEqual(set(call["Content"]),{"Simple"})
        self.assertEqual(call["ReplyToAddresses"],["reply@example.net"])
        self.assertEqual(call["Content"]["Simple"]["Attachments"][0]["RawContent"],self.s3.get_object.side_effect()["Body"].getvalue())
        self.assertEqual(call["ConfigurationSetName"],"cfg")
        self.assertEqual(call["Content"]["Simple"]["Attachments"][0]["ContentType"],"application/octet-stream")
        self.sleeper.assert_called_once_with(1.1)
        self.assertEqual(self.table.data["inbound123"]["SesMessageId"]["S"],"ses-out-1")
    def test_exact_override_only(self):
        alias="secretary@commonwealthcollective.org"
        destination="test-secretary@example.net"
        item=dict(ITEM,aliases=["Secretary@COMMONWEALTHCOLLECTIVE.ORG"])
        self.assertEqual(worker.process(item,self.s3,self.ses,self.table,BUCKET,REGION,"cfg",self.sleeper,alias,destination),"eml")
        call=self.ses.send_email.call_args.kwargs
        self.assertEqual(call["Destination"],{"ToAddresses":[destination]})
        self.assertEqual(call["FeedbackForwardingEmailAddress"],destination)
        self.assertEqual(call["FeedbackForwardingEmailAddressIdentityArn"],worker.SES_ARN_PREFIX+"identity/"+destination)
        self.ses.send_email.assert_called_once()
    def test_spoofed_visible_header_cannot_route(self):
        raw=b"To: secretary@commonwealthcollective.org\r\nFrom: sender@example.net\r\n\r\nmessage"
        self.s3.get_object.side_effect=lambda **kw:{"Body":io.BytesIO(raw),"ContentLength":len(raw)}
        worker.process(ITEM,self.s3,self.ses,self.table,BUCKET,REGION,"cfg",self.sleeper,
                       "secretary@commonwealthcollective.org","test-secretary@example.net")
        self.assertEqual(self.ses.send_email.call_args.kwargs["Destination"],{"ToAddresses":[worker.TO]})
    def test_mixed_recipients_and_partial_retry(self):
        alias="secretary@commonwealthcollective.org"
        destination="test-secretary@example.net"
        item=dict(ITEM,aliases=[alias,"other@commonwealthcollective.org"])
        self.ses.send_email.side_effect=[{"MessageId":"first"},RuntimeError("retry"),{"MessageId":"second"}]
        with self.assertRaises(worker.ForwardFailure):
            worker.process(item,self.s3,self.ses,self.table,BUCKET,REGION,"cfg",self.sleeper,alias,destination)
        self.assertIn("inbound123:default",self.table.data)
        self.assertNotIn("inbound123",self.table.data)
        self.assertEqual(worker.process(item,self.s3,self.ses,self.table,BUCKET,REGION,"cfg",self.sleeper,alias,destination),"multi_route")
        calls=[c.kwargs for c in self.ses.send_email.call_args_list]
        self.assertEqual([c["Destination"]["ToAddresses"] for c in calls],[[worker.TO],[destination],[destination]])
        self.assertNotIn(alias,calls[0]["Content"]["Simple"]["Body"]["Text"]["Data"])
        self.assertNotIn("other@commonwealthcollective.org",calls[-1]["Content"]["Simple"]["Body"]["Text"]["Data"])
        self.assertEqual(worker.process(item,self.s3,self.ses,self.table,BUCKET,REGION,"cfg",self.sleeper,alias,destination),"duplicate")
        self.assertEqual(self.ses.send_email.call_count,3)
    def test_partial_config_fails_closed(self):
        with self.assertRaises(worker.ForwardFailure):
            worker.process(ITEM,self.s3,self.ses,self.table,BUCKET,REGION,"cfg",self.sleeper,
                           "secretary@commonwealthcollective.org","")
        self.ses.send_email.assert_not_called()
    def test_failed_send_retries_no_marker(self):
        self.ses.send_email.side_effect=RuntimeError("quota throttle")
        with self.assertRaises(RuntimeError): self.process()
        self.assertFalse(self.table.data)
        self.ses.send_email.side_effect=None
        self.assertEqual(self.process(),"eml")
    def test_batch_failure_reporting(self):
        self.ses.send_email.side_effect=RuntimeError("sensitive secret never echoed")
        event={"Records":[{"eventSource":"aws:sqs","messageId":"q-id","attributes":{"MessageGroupId":worker.GROUP},"body":json.dumps(ITEM)}]}
        with patch("builtins.print") as p:
            self.assertEqual(worker.process_batch(event,self.s3,self.ses,self.table,BUCKET,REGION,"cfg",self.sleeper),
                {"batchItemFailures":[{"itemIdentifier":"q-id"}]})
            p.assert_called_once_with("forward_failed stage=ses_send exception=RuntimeError aws_code=none")
        self.assertFalse(self.table.data)
    def test_safe_aws_code_and_stage(self):
        class ClientError(Exception):
            def __init__(self,code):
                super().__init__("sensitive AWS response text")
                self.response={"Error":{"Code":code,"Message":"message contents never logged"},"RequestId":"sensitive ID"}
        self.ses.send_email.side_effect=ClientError("AccessDeniedException")
        event={"Records":[{"eventSource":"aws:sqs","messageId":"q-id","attributes":{"MessageGroupId":worker.GROUP},"body":json.dumps(ITEM)}]}
        with patch("builtins.print") as p:
            worker.process_batch(event,self.s3,self.ses,self.table,BUCKET,REGION,"cfg",self.sleeper)
            p.assert_called_once_with("forward_failed stage=ses_send exception=ClientError aws_code=AccessDeniedException iam_action=unknown iam_resource=unknown iam_reason=unknown")
        self.ses.send_email.side_effect=ClientError("attacker@example.net private\ntext")
        with patch("builtins.print") as p:
            worker.process_batch(event,self.s3,self.ses,self.table,BUCKET,REGION,"cfg",self.sleeper)
            p.assert_called_once_with("forward_failed stage=ses_send exception=ClientError aws_code=UnknownAwsCode")
    def test_access_denied_resource_categories(self):
        arn_prefix=worker.SES_ARN_PREFIX
        for target,category in (
            ("identity/"+worker.DOMAIN,"verified_domain"),
            ("identity/"+worker.FROM,"fixed_sender"),
            ("identity/"+worker.TO,"fixed_recipient"),
            ("configuration-set/cfg","exact_configuration_set"),
            ("identity/private-person@example.net","other_identity"),
            ("configuration-set/not-cfg","unknown"),
            ("template/private-sensitive-template","unknown"),
        ):
            with self.subTest(category=category):
                message=("User: arn:aws:sts::915361877680:assumed-role/private-role/private-session "
                    "is not authorized to perform: ses:SendEmail on resource: "+arn_prefix+target+
                    " because no identity-based policy allows the ses:SendEmail action")
                self.assertEqual(worker.classify_iam_denial(message,"cfg"),("SendEmail",category,"no_identity_policy"))
                class ClientError(Exception):
                    def __init__(self):
                        super().__init__("raw private error")
                        self.response={"Error":{"Code":"AccessDeniedException","Message":message}}
                failure=worker.ForwardFailure("ses_send",ClientError(),"cfg")
                self.assertEqual(failure.diagnostic(),"forward_failed stage=ses_send exception=ClientError aws_code=AccessDeniedException iam_action=SendEmail iam_resource="+category+" iam_reason=no_identity_policy")
                self.assertNotIn(target,failure.diagnostic())
                self.assertNotIn("private-role",failure.diagnostic())
    def test_access_denied_raw_and_reason(self):
        message=("User: arn:aws:sts::915361877680:assumed-role/private-role/private-session "
            "is not authorized to perform: ses:SendRawEmail on resource: "+worker.SES_ARN_PREFIX+"identity/"+worker.FROM+
            " with an explicit deny in a service control policy: arn:aws:organizations::123456789012:policy/private")
        self.assertEqual(worker.classify_iam_denial(message,"cfg"),("SendRawEmail","fixed_sender","explicit_deny"))
    def test_access_denied_multiline_and_boundary(self):
        message=("User arn:aws:sts::915361877680:assumed-role/private-role/private-session "
            "is not authorized to perform ses:SendEmail\n on resource "+worker.SES_ARN_PREFIX+"identity/"+worker.DOMAIN+
            "\n with an explicit deny in a permissions boundary: arn:aws:iam::915361877680:policy/private")
        self.assertEqual(worker.classify_iam_denial(message,"cfg"),("SendEmail","verified_domain","explicit_deny"))
    def test_access_denied_unknown_or_malicious_text(self):
        target=worker.SES_ARN_PREFIX+"identity/"+worker.TO
        messages=[
            "sender@example.com secret raw text on resource: "+target,
            "User: malicious\nis not authorized to perform: ses:SendEmail on resource: "+target,
            "User: secret is not authorized to perform: ses:SendEmail on resource: "+target+"\tsecret",
            "User: secret is not authorized to perform: ses:SendEmail on resource: "+target+"\x7fsecret",
            "A"*8193,
            None,
        ]
        for m in messages:
            with self.subTest(m=str(m)[:15]):
                self.assertEqual(worker.classify_iam_denial(m,"cfg"),("unknown","unknown","unknown"))
        self.assertEqual(worker.classify_iam_denial(
            "User: arn:aws:sts::915361877680:assumed-role/private/session is not authorized to perform: ses:SendBulkEmail on resource: "+target,
            "cfg"),("unknown","fixed_recipient","unknown"))
        class ClientError(Exception):
            def __init__(self):
                super().__init__("client error contains sender@example.com")
                self.response={"Error":{"Code":"AccessDeniedException","Message":"raw attacker secret @example.com\n"+target}}
        failure=worker.ForwardFailure("ses_send",ClientError(),"cfg")
        self.assertEqual(failure.diagnostic(),"forward_failed stage=ses_send exception=ClientError aws_code=AccessDeniedException iam_action=unknown iam_resource=unknown iam_reason=unknown")
        self.assertNotIn("example.com", failure.diagnostic())
        self.assertNotIn("arn:", failure.diagnostic())
    def test_archive_get_diagnostic(self):
        self.s3.get_object.side_effect=RuntimeError("private")
        with self.assertRaises(worker.ForwardFailure) as error: self.process()
        self.assertEqual(error.exception.diagnostic(),"forward_failed stage=archive_get exception=RuntimeError aws_code=none")
    def test_dedupe_write_diagnostic(self):
        self.table.put_item=Mock(side_effect=RuntimeError("private"))
        with self.assertRaises(worker.ForwardFailure) as error: self.process()
        self.assertEqual(error.exception.diagnostic(),"forward_failed stage=dedupe_write exception=RuntimeError aws_code=none")
        self.ses.send_email.assert_called_once()
    def test_dedupe_read_diagnostic(self):
        self.table.get_item=Mock(side_effect=RuntimeError("private"))
        with self.assertRaises(worker.ForwardFailure) as error: self.process()
        self.assertEqual(error.exception.diagnostic(),"forward_failed stage=dedupe_read exception=RuntimeError aws_code=none")
        self.ses.send_email.assert_not_called()
    def test_fifo_stops_after_failure(self):
        self.ses.send_email.side_effect=RuntimeError("quota")
        records=[{"eventSource":"aws:sqs","messageId":i,"attributes":{"MessageGroupId":worker.GROUP},
                  "body":json.dumps(dict(ITEM,id=i))} for i in ("one","two","three")]
        with patch("builtins.print"):
            result=worker.process_batch({"Records":records},self.s3,self.ses,self.table,BUCKET,REGION,"cfg",self.sleeper)
        self.assertEqual(result,{"batchItemFailures":[{"itemIdentifier":i} for i in ("one","two","three")]})
        self.ses.send_email.assert_called_once()
    def test_wrong_group_cannot_send(self):
        event={"Records":[{"eventSource":"aws:sqs","messageId":"q-id","attributes":{"MessageGroupId":"unexpected"},"body":json.dumps(ITEM)}]}
        with patch("builtins.print"):
            result=worker.process_batch(event,self.s3,self.ses,self.table,BUCKET,REGION,"cfg",self.sleeper)
        self.assertEqual(result,{"batchItemFailures":[{"itemIdentifier":"q-id"}]})
        self.ses.send_email.assert_not_called()
    def test_loop_quarantined(self):
        self.table.data["prior123"]={"MessageId":{"S":"prior123"}}
        raw=b"From: forwarder@commonwealthcollective.org\r\nX-CommonWealth-Forwarded-Archive-ID: prior123\r\n\r\nloop\r\n"
        self.s3.get_object.side_effect=lambda **kw:{"Body":io.BytesIO(raw),"ContentLength":len(raw)}
        with patch("builtins.print"):
            self.assertEqual(self.process(),"loop_archived")
        self.ses.send_email.assert_not_called()
        self.assertEqual(self.table.data["inbound123"]["Kind"]["S"],"loop_archived")
    def test_forged_loop_header_does_not_suppress(self):
        raw=b"From: attacker@example.com\r\nX-CommonWealth-Forwarded-Archive-ID: unknown\r\n\r\nmessage\r\n"
        self.s3.get_object.side_effect=lambda **kw:{"Body":io.BytesIO(raw),"ContentLength":len(raw)}
        self.assertEqual(self.process(),"eml")
    def test_short_read_retained(self):
        self.s3.get_object.side_effect=lambda **kw:{"Body":io.BytesIO(b"abc"),"ContentLength":10}
        with self.assertRaises(RuntimeError): self.process()
        self.ses.send_email.assert_not_called()
    def test_archive_bound(self):
        with self.assertRaises(worker.ForwardFailure) as error: self.process(dict(ITEM,id="../mail/old"))
        self.assertEqual(error.exception.stage,"metadata_validation")
        self.s3.get_object.assert_not_called()

class TestTemplate(unittest.TestCase):
    def test_exact_rule_new_only(self):
        with open("template.json") as f: t=json.load(f)
        r=t["Resources"]["Catchall"]["Properties"]
        self.assertEqual(r["Rule"]["Recipients"],["commonwealthcollective.org"])
        self.assertEqual(r["Rule"]["TlsPolicy"],"Require")
        self.assertEqual(r["Rule"]["Actions"][0]["S3Action"]["ObjectKeyPrefix"],"org-mail/")
        self.assertEqual(r["Rule"]["Actions"][1]["LambdaAction"]["InvocationType"],"Event")
        self.assertEqual(t["Parameters"]["EnableRule"]["Default"],"false")
        self.assertNotIn("AWS::SES::ReceiptRuleSet",[x["Type"] for x in t["Resources"].values()])
        self.assertNotIn("AWS::S3::BucketPolicy",[x["Type"] for x in t["Resources"].values()])
        self.assertEqual(t["Parameters"]["AfterExistingRule"]["Default"],"cw-website-archive")
        with open("template.json","rb") as body: self.assertLess(len(body.read()),51200)
    def test_override_policy_is_exact_and_optional(self):
        with open("template.json") as f: t=json.load(f)
        self.assertTrue(t["Parameters"]["OverrideDestination"]["NoEcho"])
        self.assertEqual(t["Parameters"]["OverrideAlias"]["Default"],"")
        self.assertEqual(t["Parameters"]["OverrideDestination"]["Default"],"")
        statements=t["Resources"]["WorkerRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
        alternate=next(x["Fn::If"] for x in statements if x.get("Fn::If",[None])[0]=="HasOverride")
        self.assertEqual(alternate[1]["Condition"]["ForAllValues:StringEquals"],{"ses:Recipients":[{"Ref":"OverrideDestination"}]})
        self.assertEqual(alternate[1]["Condition"]["StringEqualsIfExists"],{"ses:FeedbackAddress":{"Ref":"OverrideDestination"}})
        self.assertEqual(alternate[2],{"Ref":"AWS::NoValue"})
        self.assertEqual(alternate[1]["Condition"]["Null"],{"ses:Recipients":"false"})
        self.assertNotIn("*",alternate[1]["Resource"])
    def test_scoped_role(self):
        with open("template.json") as f: t=json.load(f)
        statements=t["Resources"]["WorkerRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
        send=next(x for x in statements if x.get("Action")==["ses:SendEmail"])
        self.assertEqual(send["Condition"]["ForAllValues:StringEquals"]["ses:Recipients"],[worker.TO])
        self.assertEqual(send["Condition"]["StringEquals"]["ses:FromAddress"],worker.FROM)
        self.assertNotIn("ses:FeedbackAddress",send["Condition"]["StringEquals"])
        self.assertEqual(send["Condition"]["StringEqualsIfExists"],{"ses:FeedbackAddress":worker.TO})
        self.assertEqual(len(send["Resource"]),3)
        self.assertEqual(send["Condition"]["ForAllValues:StringEquals"],{"ses:Recipients":[worker.TO]})
        self.assertEqual(send["Condition"]["Null"]["ses:Recipients"],"false")
        self.assertNotIn("*",send["Resource"])
        self.assertNotIn("ReservedConcurrentExecutions",t["Resources"]["Worker"]["Properties"])
        self.assertTrue(t["Resources"]["WorkQueue"]["Properties"]["FifoQueue"])
        self.assertTrue(t["Resources"]["WorkerFailureQueue"]["Properties"]["FifoQueue"])
        self.assertNotIn("FifoQueue",t["Resources"]["IngressFailureQueue"]["Properties"])
        self.assertEqual(t["Resources"]["WorkerMapping"]["Properties"]["BatchSize"],1)
        self.assertFalse(t["Resources"]["WorkQueue"]["Properties"]["ContentBasedDeduplication"])
        self.assertEqual(t["Resources"]["WorkQueue"]["Properties"]["RedrivePolicy"]["maxReceiveCount"],100)

if __name__=="__main__": unittest.main()
