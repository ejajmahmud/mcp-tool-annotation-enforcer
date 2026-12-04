"""Core policy engine for MCP ToolAnnotations with approval gates and audit logging."""
import hashlib
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


class ToolPolicyError(PermissionError):
    """Raised when a tool call violates policy or approval state."""


@dataclass(frozen=True)
class ResolvedAnnotations:
    read_only: bool
    destructive: bool
    idempotent: bool
    open_world: bool


@dataclass
class ExecutionPolicy:
    mode: str = "standard"  # strict_readonly | standard | permissive
    require_approval_for_destructive: bool = True
    require_approval_for_open_world: bool = False
    block_open_world: bool = False
    require_idempotent_for_retries: bool = True
    approval_ttl_seconds: float = 120.0
    allowed_tools: Optional[Tuple[str, ...]] = None
    denied_tools: Tuple[str, ...] = ()
    trusted_open_world_tools: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.mode not in ("strict_readonly", "standard", "permissive"):
            raise ValueError(f"Unsupported policy mode: {self.mode!r}")
        if self.approval_ttl_seconds <= 0:
            raise ValueError("approval_ttl_seconds must be > 0")


@dataclass
class ApprovalRequest:
    token: str
    tool_name: str
    risk_level: str
    reason: str
    created_at: float
    expires_at: float
    status: str = "pending"  # pending | approved | rejected | consumed | expired
    approver: Optional[str] = None


@dataclass
class PolicyDecision:
    tool_name: str
    decision: str  # allow | require_approval | deny
    risk_level: str
    reason: str
    annotations: ResolvedAnnotations
    approval_token: Optional[str] = None


@dataclass
class AuditRecord:
    timestamp: float
    tool_name: str
    decision: str
    risk_level: str
    reason: str
    arg_keys: Tuple[str, ...]
    is_retry: bool
    approver: Optional[str] = None


def resolve_annotations(annotations: Optional[Dict[str, Any]]) -> ResolvedAnnotations:
    """Resolve MCP ToolAnnotations using spec-compliant conservative defaults."""
    raw = annotations or {}
    read_only = bool(raw.get("readOnlyHint", False))
    destructive = False if read_only else bool(raw.get("destructiveHint", True))
    idempotent = True if read_only else bool(raw.get("idempotentHint", False))
    open_world = bool(raw.get("openWorldHint", True))
    return ResolvedAnnotations(
        read_only=read_only,
        destructive=destructive,
        idempotent=idempotent,
        open_world=open_world,
    )


def _compute_risk(ann: ResolvedAnnotations) -> str:
    if ann.read_only and not ann.open_world:
        return "low"
    if ann.destructive and ann.open_world:
        return "critical"
    if ann.destructive:
        return "high"
    if ann.open_world:
        return "medium"
    return "low"


class ToolAnnotationEnforcer:
    """Enforces client-side policies over MCP ToolAnnotations with approval gates."""

    def __init__(self, policy: Optional[ExecutionPolicy] = None) -> None:
        self.policy = policy or ExecutionPolicy()
        self._approvals: Dict[str, ApprovalRequest] = {}
        self._audit_log: List[AuditRecord] = []
        self._seq = 0

    def _next_token(self, tool_name: str, ts: float) -> str:
        self._seq += 1
        digest = hashlib.sha256(f"{tool_name}:{ts}:{self._seq}".encode("utf-8")).hexdigest()[:12]
        return f"apr-{self._seq}-{digest}"

    def _record(
        self,
        ts: float,
        tool_name: str,
        decision: str,
        risk_level: str,
        reason: str,
        args: Optional[Dict[str, Any]],
        is_retry: bool,
        approver: Optional[str] = None,
    ) -> None:
        keys = tuple(sorted(args.keys())) if isinstance(args, dict) else ()
        self._audit_log.append(
            AuditRecord(
                timestamp=ts,
                tool_name=tool_name,
                decision=decision,
                risk_level=risk_level,
                reason=reason,
                arg_keys=keys,
                is_retry=is_retry,
                approver=approver,
            )
        )

    def evaluate(
        self,
        tool_name: str,
        annotations: Optional[Dict[str, Any]] = None,
        args: Optional[Dict[str, Any]] = None,
        is_retry: bool = False,
        now: Optional[float] = None,
    ) -> PolicyDecision:
        ts = time.time() if now is None else float(now)
        ann = resolve_annotations(annotations)
        risk = _compute_risk(ann)

        def deny(reason: str) -> PolicyDecision:
            self._record(ts, tool_name, "deny", risk, reason, args, is_retry)
            return PolicyDecision(tool_name, "deny", risk, reason, ann, None)

        if tool_name in self.policy.denied_tools:
            return deny(f"Tool {tool_name!r} is explicitly denied")
        if self.policy.allowed_tools is not None and tool_name not in self.policy.allowed_tools:
            return deny(f"Tool {tool_name!r} is not in allowed_tools")

        if is_retry and self.policy.require_idempotent_for_retries and not ann.idempotent:
            return deny("Retry blocked: tool is not marked idempotentHint=True")

        if self.policy.mode == "strict_readonly" and not ann.read_only:
            return deny("strict_readonly policy requires readOnlyHint=True")

        is_trusted_ow = tool_name in self.policy.trusted_open_world_tools
        if self.policy.block_open_world and ann.open_world and not is_trusted_ow:
            return deny("openWorldHint=True blocked by execution policy")

        if self.policy.mode != "permissive":
            needs_approval = False
            reasons: List[str] = []
            if ann.destructive and self.policy.require_approval_for_destructive:
                needs_approval = True
                reasons.append("destructiveHint=True")
            if ann.open_world and self.policy.require_approval_for_open_world and not is_trusted_ow:
                needs_approval = True
                reasons.append("openWorldHint=True")

            if needs_approval:
                reason = f"Human approval required ({', '.join(reasons)})"
                token = self._next_token(tool_name, ts)
                self._approvals[token] = ApprovalRequest(
                    token=token,
                    tool_name=tool_name,
                    risk_level=risk,
                    reason=reason,
                    created_at=ts,
                    expires_at=ts + self.policy.approval_ttl_seconds,
                )
                self._record(ts, tool_name, "require_approval", risk, reason, args, is_retry)
                return PolicyDecision(tool_name, "require_approval", risk, reason, ann, token)

        reason = "Policy checks passed"
        self._record(ts, tool_name, "allow", risk, reason, args, is_retry)
        return PolicyDecision(tool_name, "allow", risk, reason, ann, None)

    def submit_approval(
        self,
        token: str,
        approver: str,
        approved: bool = True,
        now: Optional[float] = None,
    ) -> ApprovalRequest:
        req = self._approvals.get(token)
        if req is None:
            raise ToolPolicyError(f"Unknown approval token {token!r}")
        ts = time.time() if now is None else float(now)
        if ts > req.expires_at:
            req.status = "expired"
            raise ToolPolicyError(f"Approval token {token!r} expired")
        if req.status != "pending":
            raise ToolPolicyError(f"Approval token {token!r} is already {req.status}")
        if not approver or not isinstance(approver, str):
            raise ToolPolicyError("approver must be a non-empty string")
        req.approver = approver
        req.status = "approved" if approved else "rejected"
        self._record(ts, req.tool_name, req.status, req.risk_level, req.reason, None, False, approver=approver)
        return req

    def consume_approval(self, token: str, now: Optional[float] = None) -> bool:
        req = self._approvals.get(token)
        if req is None:
            raise ToolPolicyError(f"Unknown approval token {token!r}")
        ts = time.time() if now is None else float(now)
        if ts > req.expires_at:
            req.status = "expired"
            raise ToolPolicyError(f"Approval token {token!r} expired")
        if req.status != "approved":
            raise ToolPolicyError(f"Approval token {token!r} status is {req.status}, not approved")
        req.status = "consumed"
        return True

    def get_audit_log(self) -> List[AuditRecord]:
        return list(self._audit_log)
