# Cryptography and release checks

The preview is for synthetic data. Do not treat TLS 1.3, a PQ-capable policy, DNSSEC, a screenshot of a signature or a successful readiness probe as evidence of end-to-end post-quantum protection.

## Transport

Inspect the viewer key exchange from CloudFront-Viewer-TLS-Details on /healthz. Nginx logs only the sample, negotiated backend group and protocol there. The viewer is the peer connecting to CloudFront, possibly a proxy. Never use this header for authorization. Keep the ordinary authenticated request policy separate. Review database_tls events separately. Unknown groups do not count as hybrid. Enable DATABASE_REQUIRE_HYBRID=true only after the writer and every failover candidate pass a connection and read test. This requires TLS 1.3 and X25519MLKEM768. Use Node 24 with OpenSSL 3.5 or newer. Never disable RDS certificate validation to pass a test.

The regional ALB offers a hybrid-compatible policy. The private CloudFront origin uses HTTPS with TLS 1.2 compatibility. The ALB does not validate target certificates. Keep task security group ingress restricted to the ALB. DNSSEC, DKIM, ACM authentication, Cognito, SSM, provider APIs and clients are independent dependencies. Reassess each at release and after provider updates.


### Public edge compatibility and HSTS

The authorized CommonWealth preview (apex, www and preview) uses the CloudFront
SNI-only custom certificate, the `TLSv1.2_2025` viewer policy and HTTP/2 plus
HTTP/3 over QUIC. TLS 1.2 provides compatibility, not post-quantum key
agreement; capable TLS 1.3 clients can negotiate hybrid key exchange. The
provider-managed CloudFront session tickets and OCSP stapling work without a
separate toggle. A stapled response is not the same as the certificate's TLS
Feature (`status_request`, Must-Staple) extension. ACM-issued viewer
certificates do not expose an issuance option for that extension. No
certificate replacement is implied. CloudFront documents a 1-RTT HTTP/3
handshake and exposes no customer configuration toggle for TLS early data;
do not enable 0-RTT replay of authenticated or state-changing API requests.
CloudFront explicitly does not support TLS renegotiation for viewer or origin
connections; TLS 1.3 itself removed renegotiation. Do not request or enable
client-initiated renegotiation. TLS 1.2 can signal RFC 5746 secure renegotiation
without accepting a second handshake. SSL/TLS session tickets and session-ID
caching are distinct; the observer uses a bounded no-ticket TLS 1.2 reconnect
once to test session-ID resumption, without printing session IDs or secrets.
Application-Layer Protocol Negotiation (ALPN) is the modern mechanism for
HTTP/2 and HTTP/1.1; the obsolete NPN extension is merely an optional TLS 1.2
observation if the client offers it. There is no separate CloudFront setting
to turn on NPN or a viewer session-ID cache.

Public HTTP requests redirect to the same host over HTTPS. The exact `/api`
and `/api/*` behaviors remain HTTPS-only with the same origin, request policy
and disabled caching; credentials and mutation requests must not be redirected
from insecure HTTP. The health sample still uses its dedicated request policy.
The edge overrides origin HSTS with
`max-age=31536000; includeSubDomains; preload`; the preloading directive is
not a claim of inclusion in a browser's preload list. Confirm valid HTTPS on
all present and planned web subdomains, including internal ones, and inspect
[preload eligibility](https://hstspreload.org/) before any submission. List
inclusion and removal are separately managed and propagate with browser
releases, not DNS TTLs. The domain owner explicitly approved the submission;
CommonWealth Collective was submitted to the official preload list and the
public status was pending as of 2026-12-27 15:20 UTC. It is not yet confirmed
in browser releases. The private ALB origin has its own exact-name valid
certificate; it remains private. Admin uses the isolated SSM tunnel and
localhost, not a public HTTP endpoint. Email-only MX and DKIM records are
unaffected. SNI-only selects the custom certificate for compatible SNI clients;
it does not promise that CloudFront will reject every handshake without SNI
rather than presenting its default certificate. Hostname/certificate
enforcement remains mandatory.

Run `python infra/aws/application-test/observe_public_transport.py` from a
network that can reach the public names directly. Its read-only samples report
TLS protocol, hostname validation, HSTS, HTTP redirect, HTTP/3 advertisement
(and an actual HTTP/3 request if the installed curl supports it; otherwise a
verified QUIC/TLS handshake with h3 ALPN when OpenSSL supports QUIC), forced
X25519MLKEM768 TLS 1.3 hybrid key exchange if the client supports it, ordinary
session resumption, TLS ticket early-data limits, a bounded session-ID cache check, ALPN results,
optional TLS 1.2 NPN, secure renegotiation signaling (not a second handshake),
and OCSP staple observations.
It does not log session secrets, send credentials, or attempt early data.
CloudFront manages ticket keys and OCSP responses at the edge; an absent staple
on a single edge sample is not proof that stapling is disabled. The workflow
is observational; separately verify deployed config and origin security.

References: [CloudFront supported protocols and ciphers](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/secure-connections-supported-viewer-protocols-ciphers.html),
[managed TLS session tickets and OCSP stapling](https://aws.amazon.com/about-aws/whats-new/2014/08/20/amazon-cloudfront-adds-support-for-advanced-ssl-features/),
[CloudFront HTTP/3 FAQ](https://aws.amazon.com/cloudfront/faqs/),
[CloudFront HTTPS and renegotiation limitations](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/using-https.html),
[ALPN RFC 7301](https://www.rfc-editor.org/rfc/rfc7301),
[TLS 1.3 RFC 8446](https://www.rfc-editor.org/rfc/rfc8446),
[ACM public certificate request API](https://docs.aws.amazon.com/acm/latest/APIReference/API_RequestCertificate.html),
[CloudFront CNAME and SNI behavior](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/CNAMEs.html).

### Evidence from the preview

At 04:49:08 UTC on 25 December 2026, three cache misses on /healthz across the apex, www and preview produced three full viewer handshakes, three successful ALB connection records and three backend samples. Each hop showed TLS 1.3 with X25519MLKEM768. Viewer authentication used RSA-2048 with RSA-PSS. This sample establishes capability for those requests. Other clients and fallback paths may negotiate differently.

To repeat the origin check, use a private regional bucket for temporary ALB connection logs. Compare the probe timestamps with successful records and inspect field 13 (tls_keyexchange). Match the same time window in the backend tls_sample events. Record aggregate outcomes, then revert temporary logging. See [AWS connection log fields](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-connection-logs.html).

### KMS release check

The contact and signing clients require TLS 1.3 with X25519MLKEM768. Use Node 24 with OpenSSL 3.5 or later. Before rollout in each region, test the writer using a synthetic UUID and a non-deliverable address. Decrypt a fresh copy of the encrypted row on the private reader through its VPC endpoint. openContact mutates its input. Use a new copy for each negative test. Check the request IDs against CloudTrail tlsDetails.keyExchange for GenerateDataKey and Decrypt. Keep the private contact reader decrypt-only. A failed handshake blocks the operation. Roll back the affected release if necessary and keep certificate validation enabled.

## Private contacts

Provision a symmetric KMS key per environment with annual rotation. Grant GenerateDataKey and Decrypt to the contact writer and only Decrypt to the private reader for encryption context purpose=volunteer-contact-v1, with the user UUID bound as owner. Provide a private KMS endpoint for isolated readers. Set CONTACT_KEY_ARN to an immutable ARN on every reader before switching writers. The versioned envelope occupies the email text column with the two other columns null. Each write uses a fresh data key and IV. No external consumer should interpret the column as a deliverable email address.

Use CONTACT_MIGRATION_READ=true only during legacy migration. Read and re-save existing rows under a reviewed migration role, verify row counts and decryptability, then turn this flag off. The test-only plaintext path requires DEPLOYMENT_ENVIRONMENT=test. For key replacement, put the old ARN in CONTACT_PREVIOUS_KEY_ARNS on every reader before switching the current ARN. Retain old keys for snapshots. This layer covers volunteer contact fields only. Account email, narratives and logs require separate classification.

## Certificate rollout

Apply database/aurora/009_certificate_proofs.sql with the schema owner. Set CERTIFICATE_STATUS_ENABLED=true after migration on the public API. The private API requires an immutable ML_DSA_87 KMS key ARN in CERTIFICATION_KEY_ARN and GetPublicKey, Sign and Verify on that key only. Never grant signing access to the public API. Keep production authentication, self-reported name matching, required artwork and hour-approval gates intact. For rotation create a new key and publish both public keys before changing the signer. Pin the trusted SPKI through an independent channel. Publish CERTIFICATION_PUBLIC_KEYS_JSON as an array of objects with id (key ARN) and spki (base64 DER) at /api/public/certificate-keys. Never publish a private key.

Use Node 24.8+ with OpenSSL 3.5. Verify the exact downloaded HTML offline before opening. Do not use a reserialized or printed copy.

    node scripts/verify-certificate.mjs record.html trusted-ml-dsa-87.pem

Compare the reported SHA-384 digest and key ID to /api/public/certificates/UUID. Only an issued response with matching fields establishes current status. The QR is a locator. A missing response gives no assurance. Revoke using an authenticated manager POST to /api/admin/certificates/UUID/revoke. The proof and revocation tables are append-only for the runtime. Preserve copies in independent immutable storage for protection against a compromised database owner.

For archival countersigning, use an independently provisioned encrypted SLH-DSA-SHA2-256s private PEM on an offline machine. Supply the exact passphrase bytes via descriptor 3. Keep the detached signature, document and both trusted public keys together.

    node scripts/verify-certificate.mjs record.html trusted.pem seal private.pem record.sig 3<passphrase
    node scripts/verify-certificate.mjs record.html trusted.pem check archive-public.pem record.sig

Test recovery and verification after key rotation. Do not destroy any historical verification key. The offline command verifies integrity and authenticity only. It does not consult revocation records.

## Regional test templates

For a fresh deployment supply the same ContactKeyArn to both stacks. Supply CertificatePublicKeysJson to the runtime using only public verification material. Leave CertificateStatusEnabled false until migration 009 and the cw_api lookup privilege have been checked. Neither test role has signing rights. The private host uses the regional DNS entry of its own KMS endpoint so it does not redirect public container traffic.

Existing installations that cut over via parallel HTTPS resources use HttpsTask and HttpsService. Preserve their physical resource mappings and distribution aliases when applying these settings. Review the change set before execution to avoid replacing a live distribution or load balancer.
