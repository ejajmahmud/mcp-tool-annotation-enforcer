"""CLI for MCP Tool Annotation Enforcer."""
import argparse
import json
from typing import List, Optional
from .core import ExecutionPolicy, ToolAnnotationEnforcer


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate MCP ToolAnnotations against client execution policies")
    parser.add_argument("--tool", default="list_issues", help="Tool name")
    parser.add_argument("--annotations-json", help="JSON dict of MCP ToolAnnotations")
    parser.add_argument("--mode", choices=["strict_readonly", "standard", "permissive"], default="standard")
    parser.add_argument("--retry", action="store_true", help="Evaluate as a retry call")
    args = parser.parse_args(argv)

    if args.annotations_json:
        annotations = json.loads(args.annotations_json)
    else:
        annotations = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}

    enforcer = ToolAnnotationEnforcer(ExecutionPolicy(mode=args.mode))
    decision = enforcer.evaluate(args.tool, annotations, is_retry=args.retry, now=100.0)
    print(json.dumps({
        "tool": decision.tool_name,
        "decision": decision.decision,
        "riskLevel": decision.risk_level,
        "reason": decision.reason,
        "approvalToken": decision.approval_token,
    }, indent=2))
    return 0 if decision.decision == "allow" else 1


if __name__ == "__main__":
    raise SystemExit(main())
