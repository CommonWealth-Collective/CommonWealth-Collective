"""Exercise optional direct TLS/QUIC summary parsing without a network."""
import unittest
from unittest.mock import patch

from observe_public_transport import (http3, pq_hybrid, quic_handshake,
                                      alpn_probe, npn_probe, session_id_resumption)

HOST = "commonwealthcollective.website"
KEM = "X25519MLKEM768 @ default"
HYBRID_PROOF = ("Protocol version: TLSv1.3\nVerification: OK\n"
                "Negotiated TLS1.3 group: X25519MLKEM768\n")
QUIC_HELP = " -quic    Use QUIC transport\n"
QUIC_PROOF = "ALPN protocol: h3\nVerify return code: 0 (ok)\n"


class OptionalTransportProbeTests(unittest.TestCase):
    def test_hybrid_requires_client_support_and_negotiated_group(self):
        with patch("observe_public_transport.run", side_effect=[(0, KEM), (0, HYBRID_PROOF)]) as cmd:
            result = pq_hybrid(HOST)
            self.assertTrue(result["observed"])
            self.assertIn("-groups", cmd.call_args.args[0])
            self.assertIn("-verify_hostname", cmd.call_args.args[0])
        for unverified in ("Protocol version: TLSv1.3\nVerification: OK\n",
                           HYBRID_PROOF.replace("Verification: OK", "Verification error"),
                           HYBRID_PROOF.replace("X25519MLKEM768", "X25519")):
            with self.subTest(unverified=unverified):
                with patch("observe_public_transport.run", side_effect=[(0, KEM), (0, unverified)]):
                    self.assertFalse(pq_hybrid(HOST)["observed"])
        with patch("observe_public_transport.run", return_value=(0, "RSA")) as cmd:
            self.assertFalse(pq_hybrid(HOST)["observed"])
            self.assertEqual(cmd.call_count, 1)

    def test_quic_requires_negotiated_h3_and_certificate(self):
        for output, expected in [(QUIC_PROOF, True),
                                 ("ALPN protocol: h3\n", False),
                                 ("Verify return code: 0 (ok)\n", False),
                                 ("ALPN protocol: h2\nVerify return code: 0 (ok)\n", False)]:
            with self.subTest(output=output):
                with patch("observe_public_transport.run", side_effect=[(0, QUIC_HELP), (None, output)]):
                    self.assertEqual(quic_handshake(HOST)["observed"], expected)
        with patch("observe_public_transport.run", return_value=(0, "no QUIC option")) as cmd:
            self.assertFalse(quic_handshake(HOST)["observed"])
            self.assertEqual(cmd.call_count, 1)

    def test_quic_handshake_is_not_an_http3_request(self):
        with patch("observe_public_transport.run", side_effect=[
            (0, "Features: HTTP2 SSL\n"), (0, QUIC_HELP), (0, QUIC_PROOF)
        ]):
            result = http3(HOST)
            self.assertTrue(result["quic_tls"]["observed"])
            self.assertFalse(result["observed"])
            self.assertIsNone(result["http_code"])
            self.assertIsNone(result["http_version"])

    def test_http3_request_requires_curl_http3_response(self):
        with patch("observe_public_transport.run", side_effect=[
            (0, "Features: HTTP3 SSL\n"), (0, "200 3")
        ]):
            result = http3(HOST)
            self.assertTrue(result["observed"])
            self.assertTrue(result["quic_tls"]["verified"])
            self.assertEqual(result["http_code"], "200")


    def test_distinct_no_ticket_session_id_probe(self):
        from pathlib import Path
        first = {"verified": True, "resumed": False}
        resumed = {"verified": True, "resumed": True}
        with patch.object(Path, "is_file", return_value=True), \
                patch("observe_public_transport.tls", side_effect=[first, resumed]) as handshake, \
                patch("observe_public_transport.run", return_value=(0, "Session-ID: 0123AB\n")):
            result = session_id_resumption(HOST, Path("unused"))
            self.assertTrue(result["resumed"])
            self.assertTrue(result["session_id_observed"])
            self.assertFalse(result["ticket_observed"])
            self.assertEqual(handshake.call_count, 2)
            self.assertTrue(all(call.kwargs["no_ticket"] for call in handshake.call_args_list))
        with patch.object(Path, "is_file", return_value=True), \
                patch("observe_public_transport.tls", return_value=first) as handshake, \
                patch("observe_public_transport.run", return_value=(0, "Session-ID: 0123AB\nTLS session ticket lifetime hint: 100\n")):
            self.assertFalse(session_id_resumption(HOST, Path("unused"))["resumed"])
            self.assertEqual(handshake.call_count, 1)

    def test_alpn_and_npn_require_actual_negotiation(self):
        with patch("observe_public_transport.run", return_value=(0, "ALPN protocol: h2\nVerify return code: 0 (ok)\n")):
            self.assertTrue(alpn_probe(HOST, "h2")["observed"])
            self.assertFalse(alpn_probe(HOST, "http/1.1")["observed"])
        for output, expected in [("Next protocol: (1) h2\nVerify return code: 0 (ok)\n", True),
                                 ("Protocols advertised by server: h2\nVerify return code: 0 (ok)\n", False),
                                 ("Next protocol: (1) h2\n", False)]:
            with self.subTest(output=output):
                with patch("observe_public_transport.run", side_effect=[
                    (0, " -nextprotoneg    NPN option\n"), (0, output)
                ]) as probe:
                    self.assertEqual(npn_probe(HOST)["observed"], expected)
                    self.assertIn("-tls1_2", probe.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
