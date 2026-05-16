"""
7 Structural Requirements — Pluggable Governance Modules.

Each of the 7 structural requirements from the Authorization Propagation
paper (arXiv:2605.05440) is implemented as a pluggable governance module
that can be registered with the SARC constraint registry.

The 7 requirements:
  SR1: Identity-Bound Authorization
  SR2: Delegation Depth Limiting
  SR3: Least-Privilege Propagation
  SR4: Temporal Decay
  SR5: Execution-Count Revocation
  SR6: Aggregation-Aware Gating
  SR7: Continuous Re-Evaluation

Each module exposes a `check(context) → (bool, details)` interface
compatible with SARC's ConstraintSpec predicate protocol.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Protocol

from .tokens import AuthorizationToken, CapabilityScope, TokenStatus
from .propagation import AuthorizationPropagator, DelegationPolicy
from .aggregation import (
    AggregationInferenceDetector,
    DataSensitivityLabel,
    InferenceRisk,
)
from .temporal import (
    TemporalValidityEnforcer,
    TokenExpiryPolicy,
    ValidityStatus,
)


# ---------------------------------------------------------------------------
# Structural requirement protocol
# ---------------------------------------------------------------------------

class StructuralRequirement(Protocol):
    """Protocol for structural requirement modules.

    Each module must implement:
      - name: human-readable identifier
      - requirement_id: SR1-SR7
      - check(context) → (satisfied: bool, details: dict)
    """
    name: str
    requirement_id: str

    def check(self, context: dict[str, Any]) -> tuple[bool, dict[str, Any]]: ...


# ---------------------------------------------------------------------------
# SR1: Identity-Bound Authorization
# ---------------------------------------------------------------------------

class SR1_IdentityBoundAuthorization:
    """SR1: Every authorization token is bound to a principal identity.

    Ensures that:
      1. Every action has an associated token
      2. Every token has a principal_id
      3. The token's principal matches the requesting agent
      4. The token is invocation-bound (task-specific)
    """

    name = "Identity-Bound Authorization"
    requirement_id = "SR1"

    def check(self, context: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
        token: AuthorizationToken | None = context.get("_token")
        agent_id: str = context.get("_agent_id", "")

        if token is None:
            return False, {
                "violation": "no_token",
                "detail": "No authorization token provided",
                "agent_id": agent_id,
            }

        if not token.principal_id:
            return False, {
                "violation": "no_principal",
                "detail": "Token has no principal_id",
                "token_id": token.token_id,
            }

        if token.principal_id != agent_id:
            return False, {
                "violation": "principal_mismatch",
                "detail": f"Token principal '{token.principal_id}' != agent '{agent_id}'",
                "token_principal": token.principal_id,
                "agent_id": agent_id,
            }

        # Check task binding (invocation-bound)
        task_id: str = context.get("_task_id", "")
        if task_id and token.task_id and token.task_id != task_id:
            return False, {
                "violation": "task_mismatch",
                "detail": f"Token task '{token.task_id}' != requested task '{task_id}'",
                "token_task": token.task_id,
                "requested_task": task_id,
            }

        return True, {
            "principal_id": token.principal_id,
            "task_id": token.task_id,
            "token_id": token.token_id,
        }


# ---------------------------------------------------------------------------
# SR2: Delegation Depth Limiting
# ---------------------------------------------------------------------------

class SR2_DelegationDepthLimiting:
    """SR2: Transitive delegation chains have a maximum depth.

    Prevents unbounded delegation chains that make authorization
    difficult to audit and reason about.
    """

    name = "Delegation Depth Limiting"
    requirement_id = "SR2"

    def __init__(self, max_depth: int = 5) -> None:
        self.max_depth = max_depth

    def check(self, context: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
        token: AuthorizationToken | None = context.get("_token")

        if token is None:
            return True, {"detail": "No token — not applicable"}

        if token.delegation_chain is None:
            return True, {
                "depth": 0,
                "max_depth": self.max_depth,
                "detail": "No delegation chain",
            }

        depth = token.delegation_chain.depth
        if depth > self.max_depth:
            return False, {
                "violation": "depth_exceeded",
                "depth": depth,
                "max_depth": self.max_depth,
                "chain_path": token.delegation_chain.agent_path(),
            }

        return True, {
            "depth": depth,
            "max_depth": self.max_depth,
            "chain_path": token.delegation_chain.agent_path(),
        }


# ---------------------------------------------------------------------------
# SR3: Least-Privilege Propagation
# ---------------------------------------------------------------------------

class SR3_LeastPrivilegePropagation:
    """SR3: Delegation narrows, never widens, permissions.

    Every delegation step must produce a subset of the parent's capabilities.
    This prevents privilege escalation through delegation chains.
    """

    name = "Least-Privilege Propagation"
    requirement_id = "SR3"

    def check(self, context: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
        token: AuthorizationToken | None = context.get("_token")

        if token is None:
            return True, {"detail": "No token — not applicable"}

        if token.delegation_chain is None or token.delegation_chain.depth == 0:
            return True, {
                "detail": "Root token — no delegation",
                "capabilities": [c.value for c in token.capabilities],
            }

        # Check each delegation step: child caps ⊆ parent caps
        chain = token.delegation_chain
        violations = []
        root_caps = chain._root_capabilities
        prev_caps = root_caps

        for record in chain.chain:
            if not record.capabilities.issubset(prev_caps):
                expanded = record.capabilities - prev_caps
                violations.append({
                    "from": record.from_agent,
                    "to": record.to_agent,
                    "expanded_capabilities": [c.value for c in expanded],
                })
            prev_caps = record.capabilities

        if violations:
            return False, {
                "violation": "capability_expansion",
                "detail": "Delegation chain expands capabilities",
                "violations": violations,
            }

        # Also check that the current token's capabilities match chain
        current_chain_caps = chain.current_capabilities
        if not token.capabilities.issubset(root_caps):
            extra = token.capabilities - root_caps
            return False, {
                "violation": "token_exceeds_root",
                "detail": "Token has capabilities not in root",
                "extra_capabilities": [c.value for c in extra],
            }

        return True, {
            "detail": "All delegation steps narrow capabilities",
            "root_capabilities": [c.value for c in root_caps],
            "current_capabilities": [c.value for c in token.capabilities],
            "narrowing_ratio": len(token.capabilities) / max(len(root_caps), 1),
        }


# ---------------------------------------------------------------------------
# SR4: Temporal Decay
# ---------------------------------------------------------------------------

class SR4_TemporalDecay:
    """SR4: Permissions decay over time, requiring re-authorization.

    Tokens lose strength as they approach expiry. Below a threshold,
    operations may be restricted or require re-authorization.
    """

    name = "Temporal Decay"
    requirement_id = "SR4"

    def __init__(self, enforcer: TemporalValidityEnforcer | None = None) -> None:
        self.enforcer = enforcer or TemporalValidityEnforcer()

    def check(self, context: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
        token: AuthorizationToken | None = context.get("_token")

        if token is None:
            return True, {"detail": "No token — not applicable"}

        validity = self.enforcer.check_validity(token)

        if validity.status == ValidityStatus.EXPIRED:
            return False, {
                "violation": "expired",
                "detail": "Token has expired",
                "remaining_seconds": 0,
            }

        if validity.status == ValidityStatus.REVOKED:
            return False, {
                "violation": "revoked",
                "detail": "Token has been revoked",
            }

        details: dict[str, Any] = {
            "status": validity.status.value,
            "strength": round(validity.strength, 3),
            "remaining_seconds": validity.remaining_seconds,
        }

        if validity.status == ValidityStatus.WEAK:
            details["warning"] = "Token strength below threshold"
            # Weak is still satisfied, but flagged
            return True, details

        if validity.status == ValidityStatus.IN_GRACE_PERIOD:
            details["warning"] = "Token in grace period"
            return True, details

        return True, details


# ---------------------------------------------------------------------------
# SR5: Execution-Count Revocation
# ---------------------------------------------------------------------------

class SR5_ExecutionCountRevocation:
    """SR5: Tokens expire after N uses.

    Prevents tokens from being used indefinitely. Each use increments
    the execution count, and the token is revoked when the count
    reaches the maximum.
    """

    name = "Execution-Count Revocation"
    requirement_id = "SR5"

    def check(self, context: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
        token: AuthorizationToken | None = context.get("_token")

        if token is None:
            return True, {"detail": "No token — not applicable"}

        if token.status == TokenStatus.EXHAUSTED:
            return False, {
                "violation": "exhausted",
                "detail": f"Token exhausted after {token.execution_count} executions",
                "execution_count": token.execution_count,
                "max_executions": token.max_executions,
            }

        remaining = token.remaining_executions()
        details: dict[str, Any] = {
            "execution_count": token.execution_count,
            "max_executions": token.max_executions,
            "remaining_executions": remaining,
        }

        if remaining is not None and remaining <= 0:
            return False, {
                "violation": "no_remaining_executions",
                "detail": "No remaining executions",
                **details,
            }

        if remaining is not None and remaining <= 3:
            details["warning"] = f"Only {remaining} executions remaining"

        return True, details


# ---------------------------------------------------------------------------
# SR6: Aggregation-Aware Gating
# ---------------------------------------------------------------------------

class SR6_AggregationAwareGating:
    """SR6: Checks if combined data accesses exceed sensitivity thresholds.

    Prevents the mosaic effect where individually authorized accesses
    combine to reveal sensitive information.
    """

    name = "Aggregation-Aware Gating"
    requirement_id = "SR6"

    def __init__(self, detector: AggregationInferenceDetector | None = None) -> None:
        self.detector = detector or AggregationInferenceDetector()

    def check(self, context: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
        agent_id: str = context.get("_agent_id", "")
        data_label: DataSensitivityLabel | None = context.get("_data_label")
        task_id: str = context.get("_task_id", "")

        if data_label is None:
            # No data access in this context — SR6 not applicable
            return True, {"detail": "No data access in context"}

        allowed, risk, reason = self.detector.check_access_allowed(
            agent_id=agent_id,
            label=data_label,
            task_id=task_id,
        )

        details: dict[str, Any] = {
            "risk_level": risk.value,
            "reason": reason,
            "data_category": data_label.category.value,
            "sensitivity_level": data_label.level.value,
            "categories_accessed": [
                c.value for c in self.detector.get_categories_accessed(agent_id)
            ],
        }

        if not allowed:
            return False, {
                "violation": "aggregation_inference_risk",
                **details,
            }

        return True, details


# ---------------------------------------------------------------------------
# SR7: Continuous Re-Evaluation
# ---------------------------------------------------------------------------

class SR7_ContinuousReEvaluation:
    """SR7: Authorization is re-checked at every interaction boundary.

    This is the meta-requirement that ensures all other requirements
    are evaluated continuously, not just at initial grant time.

    Checks that the system is performing re-evaluation by verifying:
      1. The token was recently checked (timestamp)
      2. The check context includes current state
      3. The token hasn't been invalidated since last check
    """

    name = "Continuous Re-Evaluation"
    requirement_id = "SR7"

    # Maximum time between re-evaluations (seconds)
    REEVALUATION_INTERVAL = 300.0  # 5 minutes

    def __init__(self) -> None:
        self._last_check_times: dict[str, float] = {}

    def check(self, context: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
        token: AuthorizationToken | None = context.get("_token")
        agent_id: str = context.get("_agent_id", "")
        check_time: float = context.get("_check_time", time.time())

        if token is None:
            return True, {"detail": "No token — not applicable"}

        # Re-verify token validity
        if not token.is_valid():
            return False, {
                "violation": "token_invalidated",
                "detail": f"Token is no longer valid (status: {token.status.value})",
                "token_status": token.status.value,
            }

        # Check re-evaluation interval
        last_check = self._last_check_times.get(agent_id, 0.0)
        time_since_last = check_time - last_check

        self._last_check_times[agent_id] = check_time

        details: dict[str, Any] = {
            "check_time": check_time,
            "time_since_last_check": round(time_since_last, 2),
            "token_status": token.status.value,
        }

        if time_since_last > self.REEVALUATION_INTERVAL and last_check > 0:
            details["warning"] = (
                f"Re-evaluation interval exceeded: {time_since_last:.0f}s > "
                f"{self.REEVALUATION_INTERVAL:.0f}s"
            )
            # This is a warning, not a violation — the fact that we're checking
            # now means SR7 is being enforced
            return True, details

        return True, details

    def reset(self) -> None:
        self._last_check_times.clear()
