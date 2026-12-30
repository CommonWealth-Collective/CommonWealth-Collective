"""Fail closed if transport requirements drift in the test runtime template."""
import json
from pathlib import Path
import unittest
import subprocess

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

    def test_repo_shortcut_is_exact_and_viewer_request_only(self):
        association = {"EventType": "viewer-request",
                       "FunctionARN": {"Fn::GetAtt": ["RepositoryShortcut", "FunctionARN"]}}
        self.assertEqual(self.config["DefaultCacheBehavior"]["FunctionAssociations"], [association])
        self.assertFalse(any(b.get("FunctionAssociations") for b in self.config["CacheBehaviors"]))
        function = self.resources["RepositoryShortcut"]["Properties"]
        self.assertTrue(function["AutoPublish"])
        self.assertEqual(function["FunctionConfig"]["Runtime"], "cloudfront-js-2.0")
        # Execute the actual inline CloudFront code against the full route/method matrix.
        script = function["FunctionCode"] + r"""
const assert = require("node:assert/strict");
for (const host of ["commonwealthcollective.org", "www.commonwealthcollective.org",
                    "COMMONWEALTHCOLLECTIVE.ORG", "preview.commonwealthcollective.org",
                    "commonwealthcollective.website", "commonwealthcollective.org.evil"]) {
  for (const method of ["GET", "HEAD", "POST"]) {
    for (const uri of ["/repo", "/repo/", "/repo/child", "/api", "/", "/healthz"]) {
      const request = {headers: {host: {value: host}}, method, uri,
        querystring: {next: {value: "https://invalid.example/"}}};
      const response = handler({request});
      if (["commonwealthcollective.org", "www.commonwealthcollective.org"].includes(host.toLowerCase())
          && method !== "POST" && ["/repo", "/repo/"].includes(uri)) {
        assert.equal(response.statusCode, 302);
        assert.equal(response.headers.location.value,
          "https://github.com/CommonWealth-Collective/CommonWealth-Collective");
        assert.equal(response.headers["cache-control"].value, "no-store");
        assert.equal(response.headers["strict-transport-security"].value,
          "max-age=31536000; includeSubDomains; preload");
        assert.equal(response.headers["x-robots-tag"].value, "noindex, nofollow");
      } else {
        assert.equal(response, request);
      }
    }
  }
}
"""
        subprocess.run(["node", "-e", script], check=True)

if __name__ == "__main__":
    unittest.main()
