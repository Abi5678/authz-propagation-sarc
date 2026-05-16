"""
SARC Integration — Authz-Governed Agent Loop.

Extends SARC v0.1's GovernedAgentLoop with authorization propagation.
This is the integration layer that connects the authorization bus
to SARC's constraint compilation and runtime governance loop.

Key integration points:
1. Authorization constraints are compiled alongside SARC's regular constraints
2. The pre-action gate is enhanced with authorization checks
3. Every agent interaction boundary gets an authorization checkpoint
4. The 7 structural requirements are exposed as SARC-compatible predicates
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable, Sequence

# SARC v0.1 imports
import sys
from pathlib import Path

# Add parent SARC module to path
_sarc_path = str(Path(__file__).resolve().parent.parent.parent / "sarc-governance-builder")
if _sarc_path not in sys.path:
    sys.path.insert(0, _sarc_path)

from sarc.spec import (
    ConstraintClass,
    ConstraintRegistry,
    ConstraintResult,
    ConstraintSource,
    ConstraintSpec,
    OperatingPoint,
    ResponseProtocol,
    VerificationPoint,
)
from sarc.enforcement import (
    EnforcementDecision,
    EnforcementResult,
)
from sarc.agent_loop import (
    AgentAction,
    GovernedAgentLoop,
    StepResult,
)
from sarc.trace import TraceTree

# Authz imports
from .tokens import AuthorizationToken, CapabilityScope, TokenStatus
from .propagation import AuthorizationPropagator, DelegationPolicy
from .aggregation import AggregationInferenceDetector, DataSensitivityLabel
from .temporal import TemporalValidityEnforcer, TokenExpiryPolicy
from .bus import (
    AuthorizationBus,
    AuthorizationCheckpoint,
    CheckpointDecision,
    CheckpointResult,
    InteractionBoundary,
)
from .requirements import (
    SR1_IdentityBoundAuthorization,
    SR2_DelegationDepthLimiting,
    SR3_LeastPrivilegePropagation,
    SR4_TemporalDecay,
    SR5_ExecutionCountRevocation,
    SR6_AggregationAwareGating,
    SR7_ContinuousReEvaluation,
    StructuralRequirement,
)


# ---------------------------------------------------------------------------
# Authorization constraint predicate
# ---------------------------------------------------------------------------

class AuthorizationConstraintPredicate:
    """Wraps a structural requirement as a SARC-compatible predicate.

    SARC predicates take (context) → (bool, details). This adapter
    lets each SR module be registered as a ConstraintSpec.
    """

    def __init__(self, requirement: StructuralRequirement) -> None:
        self.requirement = requirement

    def __call__(self, context: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
        return self.requirement.check(context)


# ---------------------------------------------------------------------------
# Authz constraint spec — convenience builder
# ---------------------------------------------------------------------------

class AuthzConstraintSpec:
    """Builder for authorization-related constraint specs.

    Creates SARC ConstraintSpec objects that wrap the 7 structural
    requirements, making them first-class governance constraints.
    """

    @staticmethod
    def from_requirement(
        requirement: StructuralRequirement,
        constraint_class: ConstraintClass = ConstraintClass.HARD,
        response_protocol: ResponseProtocol = ResponseProtocol.BLOCK,
    ) -> ConstraintSpec:
        """Create a ConstraintSpec from a structural requirement module."""
        predicate = AuthorizationConstraintPredicate(requirement)
        return ConstraintSpec(
            name=f"authz_{requirement.requirement_id.lower()}",
            description=f"Authorization: {requirement.name}",
            source=ConstraintSource.REGULATORY,
            constraint_class=constraint_class,
            predicate=predicate,
            verification_point=VerificationPoint.PRE_ACTION,
            response_protocol=response_protocol,
            tags=["authorization", requirement.requirement_id],
        )


# ---------------------------------------------------------------------------
# Structural requirement module instances
# ---------------------------------------------------------------------------

def structural_requirement_modules(
    max_delegation_depth: int = 5,
    temporal_enforcer: TemporalValidityEnforcer | None = None,
    aggregation_detector: AggregationInferenceDetector | None = None,
) -> dict[str, StructuralRequirement]:
    """Create all 7 structural requirement modules with default config.

    Returns a dict mapping requirement IDs (SR1-SR7) to module instances.
    """
    return {
        "SR1": SR1_IdentityBoundAuthorization(),
        "SR2": SR2_DelegationDepthLimiting(max_depth=max_delegation_depth),
        "SR3": SR3_LeastPrivilegePropagation(),
        "SR4": SR4_TemporalDecay(enforcer=temporal_enforcer),
        "SR5": SR5_ExecutionCountRevocation(),
        "SR6": SR6_AggregationAwareGating(detector=aggregation_detector),
        "SR7": SR7_ContinuousReEvaluation(),
    }


# ---------------------------------------------------------------------------
# Authz-governed step result
# ---------------------------------------------------------------------------

@dataclass
class AuthzStepResult:
    """Extended step result with authorization checkpoint info."""
    sarc_result: StepResult
    authz_checkpoints: list[CheckpointResult] = field(default_factory=list)
    token_used: AuthorizationToken | None = None
    authz_decision: CheckpointDecision = CheckpointDecision.ALLOW


# ---------------------------------------------------------------------------
# Authz-governed agent loop
# ---------------------------------------------------------------------------

class AuthzGovernedAgentLoop:
    """SARC agent loop with integrated authorization propagation.

    This extends SARC v0.1's GovernedAgentLoop by adding authorization
    checks at every interaction boundary. The key architectural addition:
    before any action is processed through SARC's governance gates, it
    must also pass through the authorization bus.

    The integration flow:
      1. Agent proposes action
      2. → Authorization bus checks (SR1-SR7)
      3. → SARC pre-action gate (budget, constraints)
      4. → Action execution (if both allow)
      5. → Authorization re-check (SR7: continuous)
      6. → SARC post-action audit
    """

    def __init__(
        self,
        registry: ConstraintRegistry,
        authz_bus: AuthorizationBus | None = None,
        executor: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
        trace: TraceTree | None = None,
        agent_id: str = "default",
        max_delegation_depth: int = 5,
    ) -> None:
        self.registry = registry
        self.authz_bus = authz_bus or AuthorizationBus()
        self.agent_id = agent_id
        self.trace = trace or TraceTree(root_agent_id=agent_id)

        # Create the underlying SARC loop
        self.sarc_loop = GovernedAgentLoop(
            registry=registry,
            executor=executor,
            trace=self.trace,
            agent_id=agent_id,
        )

        # Register authorization constraints in SARC
        self._sr_modules = structural_requirement_modules(
            max_delegation_depth=max_delegation_depth,
            temporal_enforcer=self.authz_bus.temporal_enforcer,
            aggregation_detector=self.authz_bus.detector,
        )

        self._register_authz_constraints()

        # Stats
        self._authz_steps: int = 0
        self._authz_denied: int = 0
        self._authz_conditional: int = 0

    def _register_authz_constraints(self) -> None:
        """Register all 7 structural requirements as SARC constraints."""
        for sr_id, module in self._sr_modules.items():
            spec = AuthzConstraintSpec.from_requirement(module)
            if spec.name not in self.registry:
                self.registry.register(spec)

    def step(
        self,
        action: AgentAction,
        token: AuthorizationToken | None = None,
        data_label: DataSensitivityLabel | None = None,
        task_id: str = "",
    ) -> AuthzStepResult:
        """Process one action through the authz + SARC governance loop.

        Authorization checks happen before SARC's governance gates.
        If authorization denies, the action never reaches SARC.
        """
        self._authz_steps += 1

        # Build authorization context
        authz_context = {
            "_agent_id": action.agent_id,
            "_token": token,
            "_task_id": task_id,
            "_check_time": time.time(),
            "_action": action.action,
            "_action_params": action.params,
            "_data_label": data_label,
        }

        # --- Phase 0: Authorization checkpoint ---
        authz_result = self.authz_bus.check(
            boundary=InteractionBoundary.ACTION_REQUEST,
            agent_id=action.agent_id,
            token=token,
            capability=CapabilityScope.EXECUTE,
            data_label=data_label,
            task_id=task_id,
            context=authz_context,
        )

        checkpoints = [authz_result]

        # If denied by authorization, skip SARC entirely
        if authz_result.decision == CheckpointDecision.DENY:
            self._authz_denied += 1
            # Create a blocked SARC result
            blocked_result = StepResult(
                action=action.action,
                params=action.params,
                gated=EnforcementResult(
                    decision=EnforcementDecision.BLOCK,
                    reason=f"Authorization denied: {authz_result.reason}",
                ),
            )
            return AuthzStepResult(
                sarc_result=blocked_result,
                authz_checkpoints=checkpoints,
                token_used=token,
                authz_decision=CheckpointDecision.DENY,
            )

        if authz_result.decision == CheckpointDecision.CONDITIONAL:
            self._authz_conditional += 1

        # Use the token (increment execution count)
        if token is not None and authz_result.decision != CheckpointDecision.DENY:
            self.authz_bus.temporal_enforcer.use_token(token)

        # --- Phase 1: SARC governance loop ---
        sarc_result = self.sarc_loop.step(action)

        # --- Phase 2: Post-execution authorization re-check (SR7) ---
        if sarc_result.executed:
            post_check = self.authz_bus.check(
                boundary=InteractionBoundary.RESPONSE_DELIVERY,
                agent_id=action.agent_id,
                token=token,
                task_id=task_id,
                context={**authz_context, "_outcome": sarc_result.outcome},
            )
            checkpoints.append(post_check)

        return AuthzStepResult(
            sarc_result=sarc_result,
            authz_checkpoints=checkpoints,
            token_used=token,
            authz_decision=authz_result.decision,
        )

    def run(
        self,
        actions: Sequence[AgentAction],
        token: AuthorizationToken | None = None,
        task_id: str = "",
    ) -> list[AuthzStepResult]:
        """Run a sequence of actions through the authz + SARC loop."""
        return [
            self.step(action, token=token, task_id=task_id)
            for action in actions
        ]

    @property
    def stats(self) -> dict[str, Any]:
        return {
            "authz_steps": self._authz_steps,
            "authz_denied": self._authz_denied,
            "authz_conditional": self._authz_conditional,
            "sarc_stats": self.sarc_loop.stats,
            "bus_stats": self.authz_bus.get_stats(),
        }
