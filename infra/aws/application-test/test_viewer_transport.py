"""Fail closed if transport requirements drift in the test runtime template."""
import json
from pathlib import Path
import unittest

TEMPLATE = Path(__file__).with_name("runtime.json")

class ViewerTransportTests(unittest.TestCase):
    def setUp(self):
        self.resources = json.loads(TEMPLATE.read_text())["Resources"]
        self.config = self.resources["Distribution"]["Properties"]["DistributionConfig"]

    def test_public_https_policy(self):
        self.assertEqual(self.config["HttpVersion"], "http2and3")
        viewer = self.config["ViewerCertificate"]["Fn::If"][1]
        self.assertEqual(viewer["SslSupportMethod"], "sni-only")
        self.assertEqual(viewer["MinimumProtocolVersion"], "TLSv1.2_2025")
        default = self.config["DefaultCacheBehavior"]
        self.assertEqual(default["ViewerProtocolPolicy"], "redirect-to-https")
        self.assertEqual(default["CachePolicyId"], "4135ea2d-6df8-44a3-9df3-4b5a84be39ad")

    def test_api_transport_and_authorization_policy_preserved(self):
        default = self.config["DefaultCacheBehavior"]
        ordered = {b["PathPattern"]: b for b in self.config["CacheBehaviors"]}
        for path in ("/api", "/api/*"):
            api = ordered[path]
            self.assertEqual(api["ViewerProtocolPolicy"], "https-only")
            for key in ("TargetOriginId", "AllowedMethods", "CachedMethods",
                        "CachePolicyId", "OriginRequestPolicyId",
                        "ResponseHeadersPolicyId", "Compress"):
                self.assertEqual(api[key], default[key])
        self.assertEqual(ordered["/healthz"]["ViewerProtocolPolicy"], "redirect-to-https")
        self.assertEqual(ordered["/healthz"]["OriginRequestPolicyId"], {"Ref": "TlsSamplePolicy"})

    def test_edge_hsts_and_noindex(self):
        policy = self.resources["NoIndex"]["Properties"]["ResponseHeadersPolicyConfig"]
        self.assertEqual(policy["SecurityHeadersConfig"]["StrictTransportSecurity"], {
            "AccessControlMaxAgeSec": 31536000,
            "IncludeSubdomains": True, "Preload": True, "Override": True,
        })
        self.assertIn({"Header": "X-Robots-Tag", "Value": "noindex, nofollow", "Override": True},
                      policy["CustomHeadersConfig"]["Items"])
        self.assertEqual(self.config["DefaultCacheBehavior"]["ResponseHeadersPolicyId"],
                         {"Ref": "NoIndex"})

if __name__ == "__main__":
    unittest.main()
