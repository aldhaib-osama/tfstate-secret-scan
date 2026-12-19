import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

import tfstate_secret_scan as scan


def state(*resources):
    return {"version": 4, "terraform_version": "1.9.0", "resources": list(resources)}


def resource(address_type, name, attributes, mode="managed", index_key=None):
    instance = {"attributes": attributes}
    if index_key is not None:
        instance["index_key"] = index_key
    return {"mode": mode, "type": address_type, "name": name, "instances": [instance]}


class SecretRules(unittest.TestCase):
    def run_scan(self, *resources):
        return scan.scan_state(state(*resources))

    def test_clean_state_has_no_findings(self):
        findings = self.run_scan(resource("aws_instance", "web", {"ami": "ami-123", "instance_type": "t3.micro"}))
        self.assertEqual(findings, [])

    def test_password_attribute_is_flagged(self):
        findings = self.run_scan(resource("aws_db_instance", "main", {"password": "hunter2"}))
        self.assertEqual(findings[0]["rule"], "secret-named-attribute")
        self.assertEqual(findings[0]["attribute"], "password")
        self.assertEqual(findings[0]["severity"], "high")

    def test_nested_attribute_path(self):
        findings = self.run_scan(
            resource("aws_db_instance", "main", {"settings": {"db": {"password": "hunter2"}}})
        )
        self.assertEqual(findings[0]["attribute"], "settings.db.password")

    def test_list_index_in_path(self):
        findings = self.run_scan(
            resource("aws_iam_user", "ops", {"tags": [{"name": "a"}, {"api_key": "abc123"}]})
        )
        self.assertEqual(findings[0]["attribute"], "tags.[1].api_key")

    def test_value_never_printed(self):
        secret = "hunter2-should-not-appear"
        findings = self.run_scan(resource("aws_db_instance", "main", {"password": secret}))
        blob = json.dumps(findings)
        self.assertNotIn(secret, blob)
        self.assertIn("fp ", blob)

    def test_aws_access_key_id_value_rule(self):
        findings = self.run_scan(
            resource("aws_iam_access_key", "ci", {"id": "AKIAIOSFODNN7EXAMPLE"})
        )
        self.assertEqual(findings[0]["rule"], "aws-access-key-id")
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", json.dumps(findings))

    def test_private_key_block(self):
        findings = self.run_scan(
            resource("tls_private_key", "tls", {"body": "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"})
        )
        rules = [f["rule"] for f in findings]
        self.assertIn("private-key-block", rules)

    def test_url_with_password(self):
        findings = self.run_scan(
            resource("aws_ssm_parameter", "db_url", {"value": "postgres://app:s3cr3t@db.internal:5432/app"})
        )
        self.assertEqual(findings[0]["rule"], "url-with-password")

    def test_github_token(self):
        findings = self.run_scan(
            resource("github_repository_deploy_key", "x", {"value": "ghp_" + "a" * 36})
        )
        rules = [f["rule"] for f in findings]
        self.assertIn("github-token", rules)

    def test_key_name_match_wins_over_value_rules(self):
        findings = self.run_scan(resource("aws_db_instance", "main", {"master_password": "AKIAIOSFODNN7EXAMPLE"}))
        self.assertEqual([f["rule"] for f in findings], ["secret-named-attribute"])

    def test_empty_string_ignored(self):
        self.assertEqual(self.run_scan(resource("aws_db_instance", "main", {"password": "   "})), [])

    def test_data_mode_address_prefix(self):
        findings = self.run_scan(
            resource("aws_secretsmanager_secret_version", "db", {"secret_string": "x"}, mode="data")
        )
        self.assertTrue(findings[0]["address"].startswith("data."))

    def test_index_key_in_address(self):
        findings = self.run_scan(
            resource("aws_db_instance", "main", {"password": "hunter2"}, index_key="blue")
        )
        self.assertEqual(findings[0]["address"], "aws_db_instance.main[blue]")

    def test_instance_without_attributes_skipped(self):
        findings = self.run_scan({"mode": "managed", "type": "aws_instance", "name": "x", "instances": [{}]})
        self.assertEqual(findings, [])

    def test_findings_sorted_critical_first(self):
        findings = self.run_scan(
            resource("aws_db_instance", "a", {"password": "hunter2"}),
            resource("tls_private_key", "b", {"key": "-----BEGIN PRIVATE KEY-----\nabc"}),
        )
        self.assertEqual(findings[0]["severity"], "critical")

    def test_summary_counts(self):
        findings = self.run_scan(
            resource("aws_db_instance", "a", {"password": "hunter2", "token": "abc"}),
        )
        self.assertEqual(scan.summarize(findings)["high"], 2)


class Loading(unittest.TestCase):
    def write(self, payload):
        handle = tempfile.NamedTemporaryFile("w", suffix=".tfstate", delete=False)
        handle.write(json.dumps(payload))
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return handle.name

    def test_loads_state(self):
        path = self.write(state(resource("aws_instance", "web", {"ami": "ami-1"})))
        self.assertEqual(len(scan.load_state(path)["resources"]), 1)

    def test_rejects_non_state_json(self):
        path = self.write({"hello": "world"})
        with self.assertRaises(ValueError):
            scan.load_state(path)

    def test_rejects_list_root(self):
        path = self.write([{"a": 1}])
        with self.assertRaises(ValueError):
            scan.load_state(path)


class CommandLine(unittest.TestCase):
    def setUp(self):
        payload = state(resource("aws_db_instance", "main", {"password": "hunter2"}))
        handle = tempfile.NamedTemporaryFile("w", suffix=".tfstate", delete=False)
        handle.write(json.dumps(payload))
        handle.close()
        self.path = handle.name
        self.addCleanup(os.unlink, self.path)

    def test_exit_one_on_finding(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(scan.main([self.path]), 1)

    def test_fail_on_never(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(scan.main([self.path, "--fail-on", "never"]), 0)

    def test_json_output(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            scan.main([self.path, "--json", "--fail-on", "never"])
        payload = json.loads(buffer.getvalue())
        self.assertEqual(payload["resources"], 1)
        self.assertEqual(payload["findings"][0]["rule"], "secret-named-attribute")
        self.assertNotIn("hunter2", buffer.getvalue())

    def test_missing_file_exits_two(self):
        self.assertEqual(scan.main(["/nonexistent/terraform.tfstate"]), 2)


if __name__ == "__main__":
    unittest.main()
