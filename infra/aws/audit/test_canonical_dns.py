"""Regression assertions for independent canonical-zone audit resources."""
import json
import unittest
from pathlib import Path

TEMPLATE = json.loads(Path(__file__).with_name("canonical-dns-logs.json").read_text())
R = TEMPLATE["Resources"]


class CanonicalDNSAudit(unittest.TestCase):
    def test_separate_stack_no_legacy_mutation_or_duplicate_trail(self):
        self.assertEqual(set(R), {"CanonicalDnsKey", "CanonicalDNSLogGroup", "CanonicalDNSLogDeliveryPolicy"})
        self.assertEqual({r["Type"] for r in R.values()}, {"AWS::KMS::Key", "AWS::Logs::LogGroup", "AWS::Logs::ResourcePolicy"})
        self.assertNotIn("commonwealthcollective.website", json.dumps(TEMPLATE))
        self.assertEqual(TEMPLATE["Rules"]["DeployInUSEast1"]["Assertions"][0]["Assert"]["Fn::Equals"][1], "us-east-1")

    def test_key_bound_to_exact_log_context_and_retained(self):
        key = R["CanonicalDnsKey"]
        self.assertEqual(key["DeletionPolicy"], "Retain")
        self.assertEqual(key["UpdateReplacePolicy"], "Retain")
        self.assertIs(key["Properties"]["EnableKeyRotation"], True)
        statements = key["Properties"]["KeyPolicy"]["Statement"]
        self.assertEqual({s["Sid"] for s in statements}, {"EnableAccountIAM", "AllowDNSLogEncryption"})
        grant = next(s for s in statements if s["Sid"] == "AllowDNSLogEncryption")
        context = grant["Condition"]["ArnEquals"]["kms:EncryptionContext:aws:logs:arn"]["Fn::Sub"]
        self.assertTrue(context.endswith("/aws/route53/commonwealthcollective.org"))
        self.assertNotIn("*", context)
        log = R["CanonicalDNSLogGroup"]
        self.assertEqual(log["DeletionPolicy"], "Retain")
        self.assertEqual(log["UpdateReplacePolicy"], "Retain")
        self.assertEqual(log["Properties"]["RetentionInDays"], 30)
        self.assertEqual(log["Properties"]["KmsKeyId"], {"Fn::GetAtt": ["CanonicalDnsKey", "Arn"]})

    def test_delivery_scoped_to_existing_zone_and_account(self):
        statement = json.loads(R["CanonicalDNSLogDeliveryPolicy"]["Properties"]["PolicyDocument"]["Fn::Sub"])["Statement"][0]
        self.assertEqual(statement["Principal"], {"Service": "route53.amazonaws.com"})
        self.assertEqual(statement["Action"], ["logs:CreateLogStream", "logs:PutLogEvents"])
        self.assertTrue(statement["Resource"].endswith("/aws/route53/commonwealthcollective.org:*"))
        self.assertEqual(statement["Condition"]["StringEquals"]["aws:SourceAccount"], "${AWS::AccountId}")
        self.assertEqual(statement["Condition"]["ArnLike"]["aws:SourceArn"], "arn:${AWS::Partition}:route53:::hostedzone/${CanonicalHostedZoneId}")


if __name__ == "__main__":
    unittest.main()
