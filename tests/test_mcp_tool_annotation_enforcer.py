import contextlib
import io
import json
import unittest
from mcp_tool_annotation_enforcer import (
    ExecutionPolicy,
    ToolAnnotationEnforcer,
    ToolPolicyError,
    resolve_annotations,
)
from mcp_tool_annotation_enforcer.cli import main


class TestMcpToolAnnotationEnforcer(unittest.TestCase):
    def test_mcp_conservative_defaults_when_annotations_omitted(self):
        ann = resolve_annotations(None)
        self.assertFalse(ann.read_only)
        self.assertTrue(ann.destructive)
        self.assertFalse(ann.idempotent)
        self.assertTrue(ann.open_world)

    def test_destructive_tool_triggers_approval_gate_and_audit(self):
        enforcer = ToolAnnotationEnforcer(ExecutionPolicy(approval_ttl_seconds=30.0))
        dec = enforcer.evaluate(
            "drop_table",
            {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": False},
            args={"table": "users", "secret_token": "x"},
            now=100.0,
        )
        self.assertEqual(dec.decision, "require_approval")
        self.assertEqual(dec.risk_level, "high")
        self.assertIsNotNone(dec.approval_token)

        enforcer.submit_approval(dec.approval_token, approver="secops", approved=True, now=110.0)
        self.assertTrue(enforcer.consume_approval(dec.approval_token, now=115.0))
        with self.assertRaises(ToolPolicyError):
            enforcer.consume_approval(dec.approval_token, now=116.0)

        log = enforcer.get_audit_log()
        self.assertEqual(len(log), 2)
        self.assertEqual(log[0].arg_keys, ("secret_token", "table"))

    def test_blocks_non_idempotent_retries_and_strict_readonly(self):
        enforcer = ToolAnnotationEnforcer(ExecutionPolicy(mode="strict_readonly"))
        d1 = enforcer.evaluate("write_file", {"readOnlyHint": False, "destructiveHint": False}, now=1.0)
        self.assertEqual(d1.decision, "deny")

        std = ToolAnnotationEnforcer(ExecutionPolicy(mode="standard", require_idempotent_for_retries=True))
        d2 = std.evaluate("charge_card", {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False}, is_retry=True, now=2.0)
        self.assertEqual(d2.decision, "deny")

    def test_approval_expiry_and_open_world_block(self):
        enforcer = ToolAnnotationEnforcer(ExecutionPolicy(block_open_world=True, approval_ttl_seconds=10.0))
        blocked = enforcer.evaluate("web_fetch", {"readOnlyHint": True, "openWorldHint": True}, now=10.0)
        self.assertEqual(blocked.decision, "deny")

        gate = ToolAnnotationEnforcer(ExecutionPolicy(approval_ttl_seconds=10.0))
        dec = gate.evaluate("delete_blob", {"destructiveHint": True, "openWorldHint": False}, now=10.0)
        with self.assertRaises(ToolPolicyError):
            gate.submit_approval(dec.approval_token, approver="admin", now=25.0)

    def test_cli_main_allow_and_deny(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main([])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["decision"], "allow")

        buf2 = io.StringIO()
        with contextlib.redirect_stdout(buf2):
            rc2 = main(["--tool", "rm_rf", "--mode", "strict_readonly", "--annotations-json", '{"readOnlyHint": false}'])
        self.assertEqual(rc2, 1)
        self.assertEqual(json.loads(buf2.getvalue())["decision"], "deny")


if __name__ == "__main__":
    unittest.main()
