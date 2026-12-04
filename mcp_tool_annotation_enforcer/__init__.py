"""MCP Tool Annotation Enforcer: policy enforcement, approval gates, and audit trails."""
from .core import (
    ApprovalRequest,
    AuditRecord,
    ExecutionPolicy,
    PolicyDecision,
    ResolvedAnnotations,
    ToolAnnotationEnforcer,
    ToolPolicyError,
    resolve_annotations,
)

__version__ = "0.1.0"
__all__ = [
    "ApprovalRequest",
    "AuditRecord",
    "ExecutionPolicy",
    "PolicyDecision",
    "ResolvedAnnotations",
    "ToolAnnotationEnforcer",
    "ToolPolicyError",
    "resolve_annotations",
]
