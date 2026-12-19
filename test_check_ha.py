"""Offline tests for configuration, API responses and Nagios status."""
from contextlib import redirect_stdout
from email.message import Message
import io
import json
from pathlib import Path
import ssl
import tempfile
import unittest
from unittest.mock import Mock, patch

import check_ha


def response(payload=None, status=200, body=None):
    reply = Mock(status=status, length=0)
    reply.headers = Message()
    reply.headers["Content-Type"] = "application/json"
    reply.read.return_value = json.dumps(payload).encode() if body is None else body
    reply.__enter__ = Mock(return_value=reply)
    reply.__exit__ = Mock(return_value=False)
    return reply


def update(name, state="off", installed="1", latest="1"):
    return {"entity_id": name, "state": state,
            "attributes": {"installed_version": installed, "latest_version": latest}}


class CheckHA(unittest.TestCase):
    token = "example.mock-token.signature"
    config = {"version": "2026.11.3", "components": ["hassio", "unifi", "unifiprotect", "hacs"]}

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.secret = Path(temporary.name) / "token"
        self.secret.write_text(self.token + "\n")
        self.secret.chmod(0o640)

    def check(self, mode, replies, *extra, failure=None, url="https://ha.example/"):
        stdout = io.StringIO()
        with patch("check_ha.http.client.HTTPSConnection") as connection, redirect_stdout(stdout):
            connection.return_value.getresponse.side_effect = replies
            connection.return_value.request.side_effect = failure
            result = check_ha.main([mode, "--url", url, "--token-file", str(self.secret), *extra])
        output = stdout.getvalue()
        self.assertNotIn(self.token, output)
        return result, output, connection

    def test_discovery_and_versions(self):
        result, output, connection = self.check("software", [
            response(self.config),
            response([update("update.home_assistant_core", "on", "2026.11.3", "2026.11.4"),
                      update("update.nginx"), update("update.some_custom_component")]),
        ])
        self.assertEqual(result, 1)
        self.assertIn("2026.11.3 -> 2026.11.4", output)
        self.assertIn("UniFi Protect loaded; built-in release follows Core", output)
        self.assertIn("HACS loaded", output)
        self.assertEqual([c.args[:2] for c in connection.return_value.request.call_args_list],
                         [("GET", "/api/config"), ("GET", "/api/states")])
        self.assertTrue(connection.call_args.kwargs["context"].check_hostname)

    def test_current_and_required_update_entities(self):
        items = [update("update.example")]
        for options, code in [((), 0), (("--require-update", "update.missing"), 3)]:
            with self.subTest(options=options):
                result, _, _ = self.check("software", [response(self.config), response(items)], *options)
                self.assertEqual(result, code)

    def test_incomplete_discovery(self):
        for payload in ([], {}, [None], [update("update.os", latest=None)],
                        [update("update.os", "unavailable")], [{"entity_id": "camera.entry"}]):
            with self.subTest(payload=payload):
                result, _, _ = self.check("software", [response(self.config), response(payload)])
                self.assertEqual(result, 3)

    def test_config_missing_version(self):
        result, _, _ = self.check("software", [response({}), response([update("update.example")])])
        self.assertEqual(result, 3)

    def test_functional_states(self):
        entity = "switch.example"
        for state, expected, code in [("off", "", 0), ("off", "=on", 2),
                                      ("off", "=off", 0), ("unknown", "", 2),
                                      ("unavailable", "", 2), (None, "", 3)]:
            with self.subTest(state=state, expected=expected):
                result, _, _ = self.check("entities", [response({"entity_id": entity, "state": state})],
                                          "--entity", entity + expected)
                self.assertEqual(result, code)

    def test_missing_and_unexpected_entities(self):
        for reply, code in [(response(status=404), 2), (response(), 3), (response({}), 3)]:
            result, _, _ = self.check("entities", [reply], "--entity", "automation.example")
            self.assertEqual(result, code)

    def test_http_failures_and_redirects(self):
        for status, code in [(301, 3), (307, 3), (401, 3), (403, 3), (429, 3), (503, 2)]:
            with self.subTest(status=status):
                reply = response(status=status)
                reply.headers["Location"] = "https://other.example/"
                result, _, connection = self.check("software", [reply])
                self.assertEqual(result, code)
                self.assertEqual(connection.call_count, 1)
                reply.read.assert_not_called()

    def test_legacy_ca_preserves_verification(self):
        default_flags = ssl.create_default_context().verify_flags
        items = [self.config, [update("update.example")]]
        for options, flags in (
            ((), default_flags),
            (("--allow-legacy-ca",), default_flags & ~ssl.VERIFY_X509_STRICT),
        ):
            with self.subTest(options=options):
                result, _, connection = self.check(
                    "software", [response(item) for item in items], *options
                )
                self.assertEqual(result, 0)
                context = connection.call_args.kwargs["context"]
                self.assertEqual(context.verify_flags, flags)
                self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
                self.assertTrue(context.check_hostname)

    def test_tls_timeout_and_network_failures(self):
        for error in (ssl.SSLCertVerificationError, TimeoutError, ConnectionRefusedError):
            with self.subTest(error=error):
                result, _, _ = self.check("software", [], failure=error(self.token))
                self.assertEqual(result, 2)

    def test_invalid_large_or_truncated_json(self):
        truncated = response(self.config)
        truncated.length = 10
        replies = [response(body=b"{"), response(body=b" " * 33), truncated]
        with patch("check_ha.MAX_RESPONSE", 32):
            for reply in replies:
                result, _, _ = self.check("software", [reply])
                self.assertEqual(result, 3)

    def test_reflected_token_redacted(self):
        result, output, _ = self.check("software", [
            response(dict(self.config, version=self.token)),
            response([update("update.example", "on", "1", self.token)]),
        ])
        self.assertEqual(result, 1)
        self.assertIn("[redacted]", output)

    def test_insecure_configuration_rejected_without_request(self):
        result, _, connection = self.check("software", [], url="http://ha.example/")
        self.assertEqual(result, 3)
        connection.assert_not_called()
        self.secret.chmod(0o644)
        result, _, connection = self.check("software", [])
        self.assertEqual(result, 3)
        connection.assert_not_called()


if __name__ == "__main__":
    unittest.main()
