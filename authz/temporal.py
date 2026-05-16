"""
Temporal Validity Enforcer.

Implements SR4 (Temporal Decay) and SR5 (Execution-Count Revocation):
permissions decay over time and tokens expire after N uses.

The temporal validity enforcer manages:
1. Time-based token expiry with configurable decay functions
2. Execution-count tracking and exhaustion
3. Periodic re-evaluation of active tokens (SR7: continuous re-evaluation)
4. Grace periods and renewal workflows

Key insight from the Authorization Propagation paper: authorization must
be evaluated continuously at every interaction boundary, not just at
initial grant time. Stale authorizations are a primary failure mode.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Sequence

from .tokens import AuthorizationToken, TokenStatus


# ---------------------------------------------------------------------------
# Decay functions
# ---------------------------------------------------------------------------

class DecayFunction(str, Enum):
    """How permission strength decays over time."""
    LINEAR = "linear"           # Constant rate of decay
    EXPONENTIAL = "exponential" # Rapidly decreasing
    STEP = "step"               # Full strength until threshold, then zero
    LOGARITHMIC = "logarithmic"  # Slow initial decay, then faster


def compute_decay(
    fn: DecayFunction,
    elapsed_fraction: float,  # 0.0 = just issued, 1.0 = fully expired
) -> float:
    """Compute the remaining permission strength [0.0, 1.0].

    Args:
        fn: The decay function to use
        elapsed_fraction: How much of the token's lifetime has elapsed
                         (0.0 = just created, 1.0 = at expiry time)
    Returns:
        Remaining strength as a fraction [0.0, 1.0]
    """
    if elapsed_fraction <= 0.0:
        return 1.0
    if elapsed_fraction >= 1.0:
        return 0.0

    if fn == DecayFunction.LINEAR:
        return 1.0 - elapsed_fraction

    elif fn == DecayFunction.EXPONENTIAL:
        # Half-life at 50% of TTL
        return math.exp(-3.0 * elapsed_fraction)

    elif fn == DecayFunction.STEP:
        # Full strength until 80% of TTL, then drops to 0
        return 1.0 if elapsed_fraction < 0.8 else 0.0

    elif fn == DecayFunction.LOGARITHMIC:
        # Slow decay initially, faster later
        if elapsed_fraction < 0.5:
            return 1.0 - 0.3 * elapsed_fraction
        else:
            return 0.85 - 1.7 * (elapsed_fraction - 0.5)

    return 1.0 - elapsed_fraction


# ---------------------------------------------------------------------------
# Token expiry policy
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class TokenExpiryPolicy:
    """Policy governing how tokens expire.

    Configures both temporal and execution-count aspects of token validity.
    """
    default_ttl_seconds: float = 3600.0       # 1 hour default
    max_ttl_seconds: float = 86400.0           # 24 hours max
    min_ttl_seconds: float = 60.0              # 1 minute min
    decay_function: DecayFunction = DecayFunction.LINEAR
    decay_threshold: float = 0.3               # Below this strength, token is weak
    default_max_executions: int | None = 100   # Default execution limit
    grace_period_seconds: float = 30.0         # Grace period after expiry
    allow_renewal: bool = True                  # Can tokens be renewed?
    renewal_extension_seconds: float = 600.0   # How long renewal extends
    max_renewals: int = 3                       # Max number of renewals


# ---------------------------------------------------------------------------
# Temporal validity result
# ---------------------------------------------------------------------------

class ValidityStatus(str, Enum):
    VALID = "valid"
    WEAK = "weak"              # Below decay threshold but not expired
    EXPIRED = "expired"
    EXHAUSTED = "exhausted"    # Execution count exceeded
    REVOKED = "revoked"
    IN_GRACE_PERIOD = "in_grace_period"


@dataclass
class ValidityResult:
    """Result of a temporal validity check."""
    status: ValidityStatus
    strength: float             # 0.0 to 1.0
    remaining_seconds: float | None = None
    remaining_executions: int | None = None
    reason: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Temporal validity enforcer
# ---------------------------------------------------------------------------

class TemporalValidityEnforcer:
    """Enforces temporal decay and execution-count revocation on tokens.

    Implements SR4 (Temporal Decay) and SR5 (Execution-Count Revocation)
    by continuously evaluating token validity at every interaction boundary.

    The enforcer can:
      1. Check if a token is currently valid (considering time and executions)
      2. Compute the remaining strength of a token
      3. Revoke tokens that have expired or been exhausted
      4. Support token renewal within policy constraints
    """

    def __init__(self, policy: TokenExpiryPolicy | None = None) -> None:
        self.policy = policy or TokenExpiryPolicy()
        self._renewal_counts: dict[str, int] = {}

    def check_validity(self, token: AuthorizationToken) -> ValidityResult:
        """Check the current validity of a token.

        This implements SR7 (Continuous Re-Evaluation): every interaction
        boundary re-checks token validity.
        """
        # Check explicit status
        if token.status == TokenStatus.REVOKED:
            return ValidityResult(
                status=ValidityStatus.REVOKED,
                strength=0.0,
                reason="Token has been explicitly revoked",
            )

        if token.status == TokenStatus.EXHAUSTED:
            return ValidityResult(
                status=ValidityStatus.EXHAUSTED,
                strength=0.0,
                remaining_executions=0,
                reason=f"Token exhausted after {token.execution_count} executions",
            )

        # Check temporal validity
        now = time.time()
        if token.expires_at is not None:
            if now > token.expires_at:
                # Check grace period
                grace_end = token.expires_at + self.policy.grace_period_seconds
                if now <= grace_end:
                    return ValidityResult(
                        status=ValidityStatus.IN_GRACE_PERIOD,
                        strength=0.1,  # Minimal strength in grace period
                        remaining_seconds=grace_end - now,
                        remaining_executions=token.remaining_executions(),
                        reason="Token is in grace period",
                    )
                return ValidityResult(
                    status=ValidityStatus.EXPIRED,
                    strength=0.0,
                    remaining_seconds=0.0,
                    remaining_executions=0,
                    reason="Token has expired",
                )

        # Compute strength based on decay
        strength = 1.0
        if token.expires_at is not None and token.created_at is not None:
            total_ttl = token.expires_at - token.created_at
            if total_ttl > 0:
                elapsed = now - token.created_at
                elapsed_fraction = min(elapsed / total_ttl, 1.0)
                strength = compute_decay(self.policy.decay_function, elapsed_fraction)

        # Check execution count
        remaining_exec = token.remaining_executions()

        # Determine status
        status = ValidityStatus.VALID
        reason = "Token is valid"

        if strength < self.policy.decay_threshold:
            status = ValidityStatus.WEAK
            reason = f"Token strength ({strength:.2f}) below threshold ({self.policy.decay_threshold})"

        return ValidityResult(
            status=status,
            strength=strength,
            remaining_seconds=token.time_remaining(),
            remaining_executions=remaining_exec,
            reason=reason,
        )

    def use_token(self, token: AuthorizationToken) -> ValidityResult:
        """Attempt to use a token (incrementing execution count).

        This combines validity check with execution tracking.
        """
        validity = self.check_validity(token)

        if validity.status in (
            ValidityStatus.EXPIRED,
            ValidityStatus.EXHAUSTED,
            ValidityStatus.REVOKED,
        ):
            return validity

        # In grace period: allow one last use
        if validity.status == ValidityStatus.IN_GRACE_PERIOD:
            token.use()
            return ValidityResult(
                status=ValidityStatus.IN_GRACE_PERIOD,
                strength=0.05,
                remaining_executions=token.remaining_executions(),
                reason="Token used during grace period",
            )

        # Normal use
        success = token.use()
        if not success:
            return ValidityResult(
                status=ValidityStatus.EXHAUSTED,
                strength=0.0,
                remaining_executions=0,
                reason="Token exhausted on this use",
            )

        return ValidityResult(
            status=ValidityStatus.VALID,
            strength=validity.strength,
            remaining_seconds=token.time_remaining(),
            remaining_executions=token.remaining_executions(),
            reason="Token used successfully",
        )

    def renew_token(
        self,
        token: AuthorizationToken,
        extension_seconds: float | None = None,
    ) -> AuthorizationToken | None:
        """Attempt to renew a token.

        Renewal extends the expiry time and optionally resets execution count.
        Subject to policy constraints (max renewals, max TTL).
        """
        if not self.policy.allow_renewal:
            return None

        # Check renewal count
        renewals = self._renewal_counts.get(token.token_id, 0)
        if renewals >= self.policy.max_renewals:
            return None

        # Compute new expiry
        ext = extension_seconds or self.policy.renewal_extension_seconds
        current_expiry = token.expires_at or time.time()
        new_expiry = current_expiry + ext

        # Enforce max TTL from creation
        max_expiry = token.created_at + self.policy.max_ttl_seconds
        new_expiry = min(new_expiry, max_expiry)

        if new_expiry <= time.time():
            return None  # Would be already expired

        # Create renewed token (same properties, new expiry)
        renewed = AuthorizationToken(
            token_id=token.token_id,  # Keep same ID
            principal_id=token.principal_id,
            issuer_id=token.issuer_id,
            capabilities=token.capabilities,
            task_id=token.task_id,
            delegation_chain=token.delegation_chain,
            status=TokenStatus.ACTIVE,
            created_at=token.created_at,
            expires_at=new_expiry,
            max_executions=token.max_executions,
            execution_count=token.execution_count,  # Preserve count
            scope_description=token.scope_description,
            metadata={**token.metadata, "renewed": True, "renewal_count": renewals + 1},
        )

        self._renewal_counts[token.token_id] = renewals + 1
        return renewed

    def sweep_expired(self, tokens: Sequence[AuthorizationToken]) -> list[str]:
        """Sweep a list of tokens and mark expired ones.

        Returns list of token IDs that were expired.
        """
        expired_ids: list[str] = []
        for token in tokens:
            if token.is_valid():
                continue
            if token.status == TokenStatus.ACTIVE:
                # Check why it's invalid
                validity = self.check_validity(token)
                if validity.status == ValidityStatus.EXPIRED:
                    token.status = TokenStatus.EXPIRED
                    expired_ids.append(token.token_id)
                elif validity.status == ValidityStatus.EXHAUSTED:
                    token.status = TokenStatus.EXHAUSTED
                    expired_ids.append(token.token_id)
        return expired_ids

    def compute_strength(self, token: AuthorizationToken) -> float:
        """Compute the current strength of a token without checking validity."""
        if token.expires_at is None or token.created_at is None:
            return 1.0
        total_ttl = token.expires_at - token.created_at
        if total_ttl <= 0:
            return 0.0
        elapsed = time.time() - token.created_at
        elapsed_fraction = min(elapsed / total_ttl, 1.0)
        return compute_decay(self.policy.decay_function, elapsed_fraction)
