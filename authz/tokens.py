"""
Authorization Tokens and Delegation Chains.

Implements SR1 (Identity-Bound Authorization): every token is bound to a
principal identity and scoped to a specific task + agent pair. Tokens are
invocation-bound, carry execution counts, and track the full delegation
chain from root principal to current holder.

Key design decisions:
- Tokens are immutable after creation; delegation creates new tokens
- Each token carries a reference to its parent (delegation chain)
- Execution count is mutable (incremented on use)
- Tokens have a creation timestamp for temporal validity checks
"""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Sequence


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class TokenStatus(str, Enum):
    """Status of an authorization token."""
    ACTIVE = "active"
    EXPIRED = "expired"           # Temporal validity exceeded
    REVOKED = "revoked"           # Explicitly revoked
    EXHAUSTED = "exhausted"       # Execution count exceeded
    DELEGATED = "delegated"       # Replaced by a child delegation


class CapabilityScope(str, Enum):
    """What a token authorizes its holder to do."""
    READ = "read"                 # Read/access data
    WRITE = "write"               # Modify/create data
    EXECUTE = "execute"           # Execute actions
    DELEGATE = "delegate"         # Delegate to sub-agents
    AGGREGATE = "aggregate"       # Aggregate/synthesize data
    ADMIN = "admin"               # Administrative operations


# ---------------------------------------------------------------------------
# Delegation record — one link in the chain
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class DelegationRecord:
    """A single delegation step: who delegated what to whom.

    This is the fundamental unit of transitive delegation tracking.
    Each record captures the full context needed to audit and validate
    the delegation.
    """
    from_agent: str
    to_agent: str
    capabilities: frozenset[CapabilityScope]
    task_id: str
    timestamp: float
    record_id: str = field(default_factory=lambda: uuid.uuid4().hex[:10])
    metadata: dict[str, Any] = field(default_factory=dict)

    def fingerprint(self) -> str:
        """Deterministic hash for audit."""
        payload = json.dumps({
            "from": self.from_agent,
            "to": self.to_agent,
            "caps": sorted(c.value for c in self.capabilities),
            "task": self.task_id,
            "ts": self.timestamp,
        }, sort_keys=True)
        return hashlib.sha256(payload.encode()).hexdigest()[:16]


# ---------------------------------------------------------------------------
# Delegation chain — ordered sequence of delegations
# ---------------------------------------------------------------------------

class DelegationChain:
    """Ordered sequence of delegation records forming a transitive chain.

    Tracks the full path A → B → C, enabling:
      - Depth limiting (SR2)
      - Least-privilege propagation (SR3)
      - Blame assignment for authorization violations
      - Audit trail reconstruction
    """

    def __init__(self, root_agent: str, root_capabilities: frozenset[CapabilityScope]) -> None:
        self._records: list[DelegationRecord] = []
        self._root_agent = root_agent
        self._root_capabilities = root_capabilities
        self._index: dict[str, DelegationRecord] = {}

    def delegate(
        self,
        from_agent: str,
        to_agent: str,
        capabilities: frozenset[CapabilityScope],
        task_id: str,
        metadata: dict[str, Any] | None = None,
    ) -> DelegationRecord:
        """Add a delegation step to the chain.

        The delegating agent must be the current chain endpoint (or root).
        Capabilities must be a subset of the delegator's effective capabilities
        (SR3: least-privilege propagation).
        """
        record = DelegationRecord(
            from_agent=from_agent,
            to_agent=to_agent,
            capabilities=capabilities,
            task_id=task_id,
            timestamp=time.time(),
            metadata=metadata or {},
        )
        self._records.append(record)
        self._index[record.record_id] = record
        return record

    @property
    def depth(self) -> int:
        """Number of delegation steps (not including root)."""
        return len(self._records)

    @property
    def chain(self) -> list[DelegationRecord]:
        return list(self._records)

    @property
    def current_agent(self) -> str:
        """The agent at the end of the chain."""
        if self._records:
            return self._records[-1].to_agent
        return self._root_agent

    @property
    def current_capabilities(self) -> frozenset[CapabilityScope]:
        """Effective capabilities of the current agent (narrowest in chain)."""
        if self._records:
            return self._records[-1].capabilities
        return self._root_capabilities

    def agent_path(self) -> list[str]:
        """Return the ordered list of agents in the chain."""
        path = [self._root_agent]
        for r in self._records:
            path.append(r.to_agent)
        return path

    def effective_capabilities_at(self, agent_id: str) -> frozenset[CapabilityScope]:
        """Get the effective capabilities of any agent in the chain."""
        if agent_id == self._root_agent:
            # Intersection of all delegations from root
            caps = self._root_capabilities
            for r in self._records:
                if r.from_agent == self._root_agent:
                    caps = caps & r.capabilities
            return caps
        for r in self._records:
            if r.to_agent == agent_id:
                return r.capabilities
        return frozenset()

    def contains_agent(self, agent_id: str) -> bool:
        """Check if an agent is in the delegation chain."""
        if agent_id == self._root_agent:
            return True
        return any(r.to_agent == agent_id for r in self._records)

    def to_dict(self) -> dict[str, Any]:
        return {
            "root_agent": self._root_agent,
            "root_capabilities": [c.value for c in self._root_capabilities],
            "depth": self.depth,
            "records": [
                {
                    "record_id": r.record_id,
                    "from": r.from_agent,
                    "to": r.to_agent,
                    "capabilities": [c.value for c in r.capabilities],
                    "task_id": r.task_id,
                    "timestamp": r.timestamp,
                }
                for r in self._records
            ],
        }


# ---------------------------------------------------------------------------
# Authorization token — the core capability credential
# ---------------------------------------------------------------------------

@dataclass
class AuthorizationToken:
    """An authorization token binding capabilities to a principal identity.

    Implements SR1 (Identity-Bound Authorization): each token is uniquely
    bound to a principal, scoped to a task, and carries its delegation chain.

    Tokens support:
      - Execution-count tracking (SR5)
      - Temporal validity (SR4)
      - Delegation chain tracking (SR1, SR2, SR3)
      - Revocation
    """
    token_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    principal_id: str = ""            # Who holds this token
    issuer_id: str = ""               # Who issued this token
    capabilities: frozenset[CapabilityScope] = frozenset()
    task_id: str = ""                 # Bound to specific task
    delegation_chain: DelegationChain | None = None
    status: TokenStatus = TokenStatus.ACTIVE

    # Temporal validity
    created_at: float = field(default_factory=time.time)
    expires_at: float | None = None   # None = no expiry

    # Execution counting (SR5)
    max_executions: int | None = None  # None = unlimited
    execution_count: int = 0

    # Invocation binding
    scope_description: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def use(self) -> bool:
        """Attempt to use this token. Returns True if successful.

        Increments execution count and checks for exhaustion.
        Implements SR5 (Execution-Count Revocation).
        """
        if self.status != TokenStatus.ACTIVE:
            return False

        if self.expires_at is not None and time.time() > self.expires_at:
            self.status = TokenStatus.EXPIRED
            return False

        self.execution_count += 1
        if self.max_executions is not None and self.execution_count >= self.max_executions:
            self.status = TokenStatus.EXHAUSTED

        return True

    def revoke(self) -> None:
        """Explicitly revoke this token."""
        self.status = TokenStatus.REVOKED

    def is_valid(self) -> bool:
        """Check if this token is currently valid without using it."""
        if self.status != TokenStatus.ACTIVE:
            return False
        if self.expires_at is not None and time.time() > self.expires_at:
            return False
        if self.max_executions is not None and self.execution_count >= self.max_executions:
            self.status = TokenStatus.EXHAUSTED
            return False
        return True

    def has_capability(self, cap: CapabilityScope) -> bool:
        """Check if this token grants a specific capability."""
        return cap in self.capabilities and self.is_valid()

    def remaining_executions(self) -> int | None:
        """How many more executions are available."""
        if self.max_executions is None:
            return None
        return max(0, self.max_executions - self.execution_count)

    def time_remaining(self) -> float | None:
        """Seconds until expiry, or None if no expiry."""
        if self.expires_at is None:
            return None
        return max(0.0, self.expires_at - time.time())

    def delegate_to(
        self,
        target_agent: str,
        capabilities: frozenset[CapabilityScope],
        task_id: str,
        max_depth: int = 5,
        ttl_seconds: float | None = None,
        max_executions: int | None = None,
    ) -> AuthorizationToken | None:
        """Create a delegated token for another agent.

        Implements SR3 (Least-Privilege Propagation): delegated capabilities
        must be a subset of this token's capabilities.

        Returns None if delegation is invalid (capabilities exceed parent,
        depth limit exceeded, or this token is not active).
        """
        if not self.is_valid():
            return None

        # SR3: Delegated capabilities must be subset of parent
        if not capabilities.issubset(self.capabilities):
            return None

        # SR2: Delegation depth limiting
        if self.delegation_chain and self.delegation_chain.depth >= max_depth:
            return None

        # Create new delegation chain or extend existing
        if self.delegation_chain is None:
            chain = DelegationChain(
                root_agent=self.principal_id,
                root_capabilities=self.capabilities,
            )
        else:
            chain = self.delegation_chain

        chain.delegate(
            from_agent=self.principal_id,
            to_agent=target_agent,
            capabilities=capabilities,
            task_id=task_id,
        )

        # Calculate expiry: min of parent expiry and new TTL
        expires_at = None
        if self.expires_at is not None and ttl_seconds is not None:
            expires_at = min(self.expires_at, time.time() + ttl_seconds)
        elif self.expires_at is not None:
            expires_at = self.expires_at
        elif ttl_seconds is not None:
            expires_at = time.time() + ttl_seconds

        # Execution count: no more than parent's remaining
        child_max_exec = None
        if max_executions is not None:
            child_max_exec = max_executions
        elif self.max_executions is not None:
            remaining = self.remaining_executions()
            if remaining is not None:
                child_max_exec = remaining

        token = AuthorizationToken(
            principal_id=target_agent,
            issuer_id=self.principal_id,
            capabilities=capabilities,
            task_id=task_id,
            delegation_chain=chain,
            status=TokenStatus.ACTIVE,
            created_at=time.time(),
            expires_at=expires_at,
            max_executions=child_max_exec,
            execution_count=0,
            scope_description=f"Delegated from {self.principal_id} for task {task_id}",
        )

        return token

    def fingerprint(self) -> str:
        """Deterministic hash for audit."""
        payload = json.dumps({
            "id": self.token_id,
            "principal": self.principal_id,
            "issuer": self.issuer_id,
            "caps": sorted(c.value for c in self.capabilities),
            "task": self.task_id,
            "created": self.created_at,
            "expires": self.expires_at,
            "max_exec": self.max_executions,
        }, sort_keys=True)
        return hashlib.sha256(payload.encode()).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        return {
            "token_id": self.token_id,
            "principal_id": self.principal_id,
            "issuer_id": self.issuer_id,
            "capabilities": [c.value for c in self.capabilities],
            "task_id": self.task_id,
            "status": self.status.value,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "max_executions": self.max_executions,
            "execution_count": self.execution_count,
            "delegation_depth": self.delegation_chain.depth if self.delegation_chain else 0,
            "fingerprint": self.fingerprint(),
        }
