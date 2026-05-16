"""
Authorization Propagation Engine.

Implements the core authorization propagation logic, including:
- Delegation policy enforcement
- Transitive delegation validation
- Least-privilege narrowing across delegation steps

This is the engine that connects tokens to the enforcement bus and
structural requirement modules.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Sequence

from .tokens import (
    AuthorizationToken,
    CapabilityScope,
    DelegationChain,
    DelegationRecord,
    TokenStatus,
)


# ---------------------------------------------------------------------------
# Delegation policy — rules governing how delegation works
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class DelegationPolicy:
    """Policy governing how authorization propagates through delegation.

    This encodes SR2 (Delegation Depth Limiting) and SR3 (Least-Privilege
    Propagation) as configurable policy.
    """
    max_depth: int = 5                    # SR2: Maximum delegation chain depth
    require_subset: bool = True           # SR3: Delegated caps must be subset
    ttl_decay_factor: float = 0.8        # Each delegation level reduces TTL by this factor
    execution_decay_factor: float = 0.8   # Each level reduces max executions
    min_ttl_seconds: float = 60.0        # Minimum TTL for any token
    min_executions: int = 1               # Minimum execution count for any token
    allow_self_delegation: bool = False   # Can an agent delegate to itself?
    require_task_binding: bool = True     # Must delegated tokens be task-bound?
    revocation_propagates: bool = True    # Does revoking a parent revoke children?


# ---------------------------------------------------------------------------
# Propagation result
# ---------------------------------------------------------------------------

class PropagationStatus(str, Enum):
    ALLOWED = "allowed"
    DEPTH_EXCEEDED = "depth_exceeded"
    CAPABILITY_EXPANSION = "capability_expansion"   # Tried to widen permissions
    TOKEN_INVALID = "token_invalid"
    POLICY_VIOLATION = "policy_violation"
    SUCCESS = "success"


@dataclass
class PropagationResult:
    """Result of an authorization propagation attempt."""
    status: PropagationStatus
    token: AuthorizationToken | None = None
    reason: str = ""
    delegation_chain: DelegationChain | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Authorization propagator
# ---------------------------------------------------------------------------

class AuthorizationPropagator:
    """Engine for propagating authorization through delegation chains.

    This is the core component that enforces authorization invariants as
    non-human principals retrieve data, delegate tasks, and synthesize
    results across changing boundaries.

    Key responsibilities:
      1. Validate delegation requests against policy
      2. Create delegated tokens with narrowed permissions
      3. Track the full delegation chain for audit
      4. Enforce depth limits and capability narrowing
    """

    def __init__(self, policy: DelegationPolicy | None = None) -> None:
        self.policy = policy or DelegationPolicy()
        self._tokens: dict[str, AuthorizationToken] = {}
        self._revoked: set[str] = set()

    def issue_root_token(
        self,
        principal_id: str,
        capabilities: frozenset[CapabilityScope],
        task_id: str,
        ttl_seconds: float | None = None,
        max_executions: int | None = None,
    ) -> AuthorizationToken:
        """Issue a root authorization token (no delegation chain)."""
        chain = DelegationChain(
            root_agent=principal_id,
            root_capabilities=capabilities,
        )

        expires_at = None
        if ttl_seconds is not None:
            expires_at = time.time() + ttl_seconds

        token = AuthorizationToken(
            principal_id=principal_id,
            issuer_id=principal_id,  # Self-issued for root
            capabilities=capabilities,
            task_id=task_id,
            delegation_chain=chain,
            status=TokenStatus.ACTIVE,
            created_at=time.time(),
            expires_at=expires_at,
            max_executions=max_executions,
            execution_count=0,
            scope_description=f"Root token for {principal_id} on task {task_id}",
        )

        self._tokens[token.token_id] = token
        return token

    def delegate(
        self,
        parent_token: AuthorizationToken,
        target_agent: str,
        capabilities: frozenset[CapabilityScope],
        task_id: str,
        ttl_seconds: float | None = None,
        max_executions: int | None = None,
    ) -> PropagationResult:
        """Attempt to delegate authorization from parent to target.

        Enforces:
          - SR2: Delegation depth limiting
          - SR3: Least-privilege propagation (subset only)
          - Policy: TTL decay, execution decay
        """
        # Validate parent token
        if not parent_token.is_valid():
            return PropagationResult(
                status=PropagationStatus.TOKEN_INVALID,
                reason=f"Parent token {parent_token.token_id} is not valid "
                       f"(status: {parent_token.status.value})",
            )

        # Check for self-delegation
        if not self.policy.allow_self_delegation and target_agent == parent_token.principal_id:
            return PropagationResult(
                status=PropagationStatus.POLICY_VIOLATION,
                reason="Self-delegation is not allowed by policy",
            )

        # SR2: Check delegation depth
        current_depth = parent_token.delegation_chain.depth if parent_token.delegation_chain else 0
        if current_depth >= self.policy.max_depth:
            return PropagationResult(
                status=PropagationStatus.DEPTH_EXCEEDED,
                reason=f"Delegation depth {current_depth} exceeds max {self.policy.max_depth}",
            )

        # SR3: Check capability subset
        if self.policy.require_subset and not capabilities.issubset(parent_token.capabilities):
            extra = capabilities - parent_token.capabilities
            return PropagationResult(
                status=PropagationStatus.CAPABILITY_EXPANSION,
                reason=f"Delegation attempts to expand capabilities: "
                       f"{[c.value for c in extra]} not in parent",
                metadata={"expanded_capabilities": [c.value for c in extra]},
            )

        # Task binding check
        if self.policy.require_task_binding and not task_id:
            return PropagationResult(
                status=PropagationStatus.POLICY_VIOLATION,
                reason="Task binding is required but no task_id provided",
            )

        # Apply TTL decay
        effective_ttl = ttl_seconds
        if effective_ttl is not None and parent_token.time_remaining() is not None:
            # Decay by factor, but don't exceed parent's remaining time
            decayed_ttl = effective_ttl * (self.policy.ttl_decay_factor ** (current_depth + 1))
            parent_remaining = parent_token.time_remaining()
            if parent_remaining is not None:
                effective_ttl = min(decayed_ttl, parent_remaining)
            else:
                effective_ttl = decayed_ttl
            effective_ttl = max(effective_ttl, self.policy.min_ttl_seconds)

        # Apply execution decay
        effective_max_exec = max_executions
        if effective_max_exec is None and parent_token.max_executions is not None:
            parent_remaining = parent_token.remaining_executions()
            if parent_remaining is not None:
                effective_max_exec = max(
                    int(parent_remaining * self.policy.execution_decay_factor),
                    self.policy.min_executions,
                )

        # Create delegated token
        delegated = parent_token.delegate_to(
            target_agent=target_agent,
            capabilities=capabilities,
            task_id=task_id,
            max_depth=self.policy.max_depth,
            ttl_seconds=effective_ttl,
            max_executions=effective_max_exec,
        )

        if delegated is None:
            return PropagationResult(
                status=PropagationStatus.POLICY_VIOLATION,
                reason="Token delegation failed (likely capability or depth violation)",
            )

        self._tokens[delegated.token_id] = delegated
        return PropagationResult(
            status=PropagationStatus.SUCCESS,
            token=delegated,
            reason=f"Delegated to {target_agent} with {len(capabilities)} capabilities",
            delegation_chain=delegated.delegation_chain,
        )

    def revoke_token(self, token_id: str) -> bool:
        """Revoke a token. If revocation_propagates, also revoke children."""
        token = self._tokens.get(token_id)
        if token is None:
            return False

        token.revoke()
        self._revoked.add(token_id)

        if self.policy.revocation_propagates:
            # Revoke all tokens whose delegation chain includes this principal
            principal = token.principal_id
            for tid, t in self._tokens.items():
                if t.delegation_chain and t.delegation_chain.contains_agent(principal):
                    if tid != token_id:  # Already revoked above
                        t.revoke()
                        self._revoked.add(tid)

        return True

    def validate_token(self, token: AuthorizationToken) -> PropagationResult:
        """Validate a token's current state."""
        if not token.is_valid():
            return PropagationResult(
                status=PropagationStatus.TOKEN_INVALID,
                reason=f"Token {token.token_id} is {token.status.value}",
            )
        return PropagationResult(
            status=PropagationStatus.ALLOWED,
            token=token,
            reason="Token is valid",
        )

    def get_token(self, token_id: str) -> AuthorizationToken | None:
        return self._tokens.get(token_id)

    def all_tokens(self) -> list[AuthorizationToken]:
        return list(self._tokens.values())

    def active_tokens(self) -> list[AuthorizationToken]:
        return [t for t in self._tokens.values() if t.is_valid()]

    def revoked_token_ids(self) -> set[str]:
        return set(self._revoked)
