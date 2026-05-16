"""
Authorization Enforcement Bus.

Implements the authorization checkpoint architecture: every agent interaction
boundary gets an authorization checkpoint. The bus is the central coordinator
that routes all authorization checks through the appropriate modules.

From the Authorization Propagation paper (arXiv:2605.05440):
"Identity governance must be infrastructure, evaluated continuously at every
interaction boundary."

The bus coordinates:
1. Token validation (SR1, SR7)
2. Delegation checks (SR2, SR3)
3. Temporal validity (SR4, SR5)
4. Aggregation inference (SR6)

It integrates with SARC's governance loop as a pre-action gate enhancement.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Sequence

from .tokens import AuthorizationToken, CapabilityScope, TokenStatus
from .propagation import AuthorizationPropagator, DelegationPolicy, PropagationResult, PropagationStatus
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
# Interaction boundary — where authorization is checked
# ---------------------------------------------------------------------------

class InteractionBoundary(str, Enum):
    """Types of interaction boundaries where authorization is checked.

    The paper argues that authorization must be checked at every boundary,
    not just at initial grant time.
    """
    AGENT_STARTUP = "agent_startup"         # Agent initializing
    ACTION_REQUEST = "action_request"       # Agent requesting to perform an action
    DATA_ACCESS = "data_access"             # Agent requesting data
    DELEGATION = "delegation"               # Agent delegating to another agent
    AGGREGATION = "aggregation"             # Agent synthesizing data
    CROSS_AGENT = "cross_agent"             # Communication between agents
    EXTERNAL_CALL = "external_call"         # Call to external system
    RESPONSE_DELIVERY = "response_delivery" # Delivering results to user


# ---------------------------------------------------------------------------
# Checkpoint result
# ---------------------------------------------------------------------------

class CheckpointDecision(str, Enum):
    """Decision from an authorization checkpoint."""
    ALLOW = "allow"
    DENY = "deny"
    CONDITIONAL = "conditional"     # Allow with conditions/restrictions
    DEFER = "defer"                 # Defer to human review
    RETRY = "retry"                 # Retry with different token/params


@dataclass
class CheckpointResult:
    """Result from an authorization checkpoint evaluation."""
    decision: CheckpointDecision
    boundary: InteractionBoundary
    agent_id: str
    token_id: str | None = None
    reason: str = ""
    conditions: list[str] = field(default_factory=list)
    risk_level: InferenceRisk = InferenceRisk.NONE
    strength: float = 1.0
    timestamp: float = field(default_factory=time.time)
    metadata: dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Authorization checkpoint — a single check point
# ---------------------------------------------------------------------------

@dataclass
class AuthorizationCheckpoint:
    """Configuration for an authorization checkpoint.

    Each checkpoint is bound to a specific interaction boundary and
    specifies which checks to perform.
    """
    boundary: InteractionBoundary
    check_token_validity: bool = True
    check_delegation: bool = True
    check_temporal: bool = True
    check_aggregation: bool = True
    required_capabilities: frozenset[CapabilityScope] = frozenset()
    description: str = ""


# ---------------------------------------------------------------------------
# Authorization bus
# ---------------------------------------------------------------------------

class AuthorizationBus:
    """Central authorization enforcement bus.

    Coordinates all authorization checks at every interaction boundary.
    This is the key architectural component that makes authorization
    infrastructure rather than an add-on.

    Design principles:
      1. Every interaction boundary gets a checkpoint
      2. Capability tokens are invocation-bound (scoped to task + agent)
      3. Continuous re-evaluation (SR7)
      4. Composable checks (token + delegation + temporal + aggregation)
    """

    def __init__(
        self,
        propagator: AuthorizationPropagator | None = None,
        detector: AggregationInferenceDetector | None = None,
        temporal_enforcer: TemporalValidityEnforcer | None = None,
    ) -> None:
        self.propagator = propagator or AuthorizationPropagator()
        self.detector = detector or AggregationInferenceDetector()
        self.temporal_enforcer = temporal_enforcer or TemporalValidityEnforcer()
        self._checkpoints: dict[InteractionBoundary, AuthorizationCheckpoint] = {}
        self._decision_log: list[CheckpointResult] = []

        # Register default checkpoints for all boundaries
        for boundary in InteractionBoundary:
            self._checkpoints[boundary] = AuthorizationCheckpoint(
                boundary=boundary,
                description=f"Default checkpoint for {boundary.value}",
            )

    def register_checkpoint(self, checkpoint: AuthorizationCheckpoint) -> None:
        """Register or update a checkpoint for a boundary."""
        self._checkpoints[checkpoint.boundary] = checkpoint

    def check(
        self,
        boundary: InteractionBoundary,
        agent_id: str,
        token: AuthorizationToken | None = None,
        capability: CapabilityScope | None = None,
        data_label: DataSensitivityLabel | None = None,
        task_id: str = "",
        context: dict[str, Any] | None = None,
    ) -> CheckpointResult:
        """Evaluate authorization at an interaction boundary.

        This is the main entry point. Every agent interaction passes through
        this method, which coordinates all authorization checks.
        """
        ctx = context or {}
        checkpoint = self._checkpoints.get(boundary)

        if checkpoint is None:
            return CheckpointResult(
                decision=CheckpointDecision.DENY,
                boundary=boundary,
                agent_id=agent_id,
                reason="No checkpoint registered for this boundary",
            )

        # --- Check 1: Token validity (SR1, SR7) ---
        if checkpoint.check_token_validity and token is not None:
            if not token.is_valid():
                return CheckpointResult(
                    decision=CheckpointDecision.DENY,
                    boundary=boundary,
                    agent_id=agent_id,
                    token_id=token.token_id if token else None,
                    reason=f"Token is not valid (status: {token.status.value})",
                )

        # --- Check 2: Required capabilities ---
        if capability is not None:
            required_caps = checkpoint.required_capabilities | frozenset({capability})
            if token is not None:
                if not required_caps.issubset(token.capabilities):
                    missing = required_caps - token.capabilities
                    return CheckpointResult(
                        decision=CheckpointDecision.DENY,
                        boundary=boundary,
                        agent_id=agent_id,
                        token_id=token.token_id,
                        reason=f"Missing capabilities: {[c.value for c in missing]}",
                    )
            elif required_caps:
                return CheckpointResult(
                    decision=CheckpointDecision.DENY,
                    boundary=boundary,
                    agent_id=agent_id,
                    reason=f"No token provided; required: {[c.value for c in required_caps]}",
                )

        # --- Check 3: Temporal validity (SR4, SR5) ---
        strength = 1.0
        if checkpoint.check_temporal and token is not None:
            validity = self.temporal_enforcer.check_validity(token)
            strength = validity.strength

            if validity.status == ValidityStatus.EXPIRED:
                return CheckpointResult(
                    decision=CheckpointDecision.DENY,
                    boundary=boundary,
                    agent_id=agent_id,
                    token_id=token.token_id,
                    reason="Token has expired",
                    strength=0.0,
                )

            if validity.status == ValidityStatus.EXHAUSTED:
                return CheckpointResult(
                    decision=CheckpointDecision.DENY,
                    boundary=boundary,
                    agent_id=agent_id,
                    token_id=token.token_id,
                    reason=f"Token exhausted ({token.execution_count}/{token.max_executions} uses)",
                    strength=0.0,
                )

            if validity.status == ValidityStatus.IN_GRACE_PERIOD:
                return CheckpointResult(
                    decision=CheckpointDecision.CONDITIONAL,
                    boundary=boundary,
                    agent_id=agent_id,
                    token_id=token.token_id,
                    reason="Token in grace period — limited operations only",
                    conditions=["grace_period_restricted"],
                    strength=validity.strength,
                )

            if validity.status == ValidityStatus.WEAK:
                # Allow but flag as weak
                strength = validity.strength

        # --- Check 4: Aggregation inference (SR6) ---
        risk = InferenceRisk.NONE
        if checkpoint.check_aggregation and data_label is not None:
            allowed, risk, reason = self.detector.check_access_allowed(
                agent_id=agent_id,
                label=data_label,
                task_id=task_id,
            )
            if not allowed:
                return CheckpointResult(
                    decision=CheckpointDecision.DENY,
                    boundary=boundary,
                    agent_id=agent_id,
                    token_id=token.token_id if token else None,
                    reason=reason,
                    risk_level=risk,
                )
            # Record the access so future checks can detect aggregation
            from .aggregation import DataAccessRecord
            self.detector.record_access(DataAccessRecord(
                agent_id=agent_id,
                task_id=task_id,
                label=data_label,
                token_id=token.token_id if token else "",
            ))

        # --- Check 5: Delegation validity (SR2, SR3) ---
        if checkpoint.check_delegation and token is not None and token.delegation_chain:
            chain = token.delegation_chain
            # Check depth against policy
            if chain.depth > self.propagator.policy.max_depth:
                return CheckpointResult(
                    decision=CheckpointDecision.DENY,
                    boundary=boundary,
                    agent_id=agent_id,
                    token_id=token.token_id,
                    reason=f"Delegation depth {chain.depth} exceeds max {self.propagator.policy.max_depth}",
                )

        # All checks passed — determine decision
        decision = CheckpointDecision.ALLOW
        conditions: list[str] = []
        reason = "Authorization granted"

        if strength < 0.5:
            conditions.append("weak_token")
        if risk in (InferenceRisk.LOW, InferenceRisk.MEDIUM):
            conditions.append(f"inference_risk_{risk.value}")

        if conditions and strength < self.temporal_enforcer.policy.decay_threshold:
            decision = CheckpointDecision.CONDITIONAL
            reason = f"Authorization conditional: {', '.join(conditions)}"
        elif conditions:
            decision = CheckpointDecision.ALLOW
            reason = f"Authorization granted with notes: {', '.join(conditions)}"

        result = CheckpointResult(
            decision=decision,
            boundary=boundary,
            agent_id=agent_id,
            token_id=token.token_id if token else None,
            reason=reason,
            conditions=conditions,
            risk_level=risk,
            strength=strength,
            metadata=ctx,
        )

        self._decision_log.append(result)
        return result

    def check_delegation(
        self,
        parent_token: AuthorizationToken,
        target_agent: str,
        capabilities: frozenset[CapabilityScope],
        task_id: str,
    ) -> tuple[PropagationResult, CheckpointResult]:
        """Check and execute a delegation through the bus.

        Combines the checkpoint evaluation with the actual delegation.
        """
        # First check the delegation boundary
        checkpoint_result = self.check(
            boundary=InteractionBoundary.DELEGATION,
            agent_id=parent_token.principal_id,
            token=parent_token,
            capability=CapabilityScope.DELEGATE,
            task_id=task_id,
        )

        if checkpoint_result.decision == CheckpointDecision.DENY:
            return (
                PropagationResult(
                    status=PropagationStatus.POLICY_VIOLATION,
                    reason=checkpoint_result.reason,
                ),
                checkpoint_result,
            )

        # Execute delegation
        prop_result = self.propagator.delegate(
            parent_token=parent_token,
            target_agent=target_agent,
            capabilities=capabilities,
            task_id=task_id,
        )

        return prop_result, checkpoint_result

    def get_decision_log(self) -> list[CheckpointResult]:
        return list(self._decision_log)

    def get_stats(self) -> dict[str, Any]:
        """Compute statistics about authorization decisions."""
        total = len(self._decision_log)
        if total == 0:
            return {"total": 0}

        decisions = {}
        for result in self._decision_log:
            key = result.decision.value
            decisions[key] = decisions.get(key, 0) + 1

        return {
            "total": total,
            "decisions": decisions,
            "deny_rate": decisions.get("deny", 0) / total,
            "allow_rate": decisions.get("allow", 0) / total,
        }

    def clear_log(self) -> None:
        self._decision_log.clear()
