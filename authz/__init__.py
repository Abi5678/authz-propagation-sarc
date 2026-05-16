"""
Authz Propagation — Authorization Propagation for SARC Runtime Governance.

Extends SARC v0.1 with formal authorization enforcement across agent
delegation chains, addressing three critical sub-problems:

1. Transitive Delegation — tracking and constraining authorization as it
   propagates through A → B → C delegation chains
2. Aggregation Inference — preventing unauthorized data synthesis from
   individually-authorized but collectively-sensitive data accesses
3. Temporal Validity — enforcing time-based permission decay and
   execution-count revocation

Based on: arXiv:2605.05440 — Authorization Propagation for Non-Human
Principals in Multi-Agent Systems (Krti Tallam, Kamiwaza AI, 2026)

Implements the 7 structural requirements from the paper:
  SR1: Identity-Bound Authorization — every token is bound to a principal identity
  SR2: Delegation Depth Limiting — transitive chains have a maximum depth
  SR3: Least-Privilege Propagation — delegation narrows, never widens, permissions
  SR4: Temporal Decay — permissions decay over time, requiring re-authorization
  SR5: Execution-Count Revocation — tokens expire after N uses
  SR6: Aggregation-Aware Gating — checks if combined data accesses exceed sensitivity
  SR7: Continuous Re-Evaluation — authorization is re-checked at every boundary
"""

from .tokens import (
    AuthorizationToken,
    CapabilityScope,
    DelegationChain,
    DelegationRecord,
    TokenStatus,
)
from .propagation import (
    AuthorizationPropagator,
    DelegationPolicy,
    PropagationResult,
)
from .aggregation import (
    AggregationInferenceDetector,
    DataCategory,
    DataSensitivityLabel,
    SensitivityLevel,
    InferenceRisk,
)
from .temporal import (
    TemporalValidityEnforcer,
    DecayFunction,
    TokenExpiryPolicy,
)
from .bus import (
    AuthorizationBus,
    AuthorizationCheckpoint,
    CheckpointResult,
    InteractionBoundary,
)
from .integration import (
    AuthzGovernedAgentLoop,
    AuthzConstraintSpec,
    AuthorizationConstraintPredicate,
    StructuralRequirement,
    structural_requirement_modules,
)
from .requirements import (
    SR1_IdentityBoundAuthorization,
    SR2_DelegationDepthLimiting,
    SR3_LeastPrivilegePropagation,
    SR4_TemporalDecay,
    SR5_ExecutionCountRevocation,
    SR6_AggregationAwareGating,
    SR7_ContinuousReEvaluation,
)

__version__ = "0.1.0"

__all__ = [
    # Tokens
    "AuthorizationToken",
    "CapabilityScope",
    "DelegationChain",
    "DelegationRecord",
    "TokenStatus",
    # Propagation
    "AuthorizationPropagator",
    "DelegationPolicy",
    "PropagationResult",
    # Aggregation
    "AggregationInferenceDetector",
    "DataCategory",
    "DataSensitivityLabel",
    "SensitivityLevel",
    "InferenceRisk",
    # Temporal
    "TemporalValidityEnforcer",
    "DecayFunction",
    "TokenExpiryPolicy",
    # Bus
    "AuthorizationBus",
    "AuthorizationCheckpoint",
    "CheckpointResult",
    "InteractionBoundary",
    # Integration
    "AuthzGovernedAgentLoop",
    "AuthzConstraintSpec",
    "AuthorizationConstraintPredicate",
    "StructuralRequirement",
    "structural_requirement_modules",
    # Structural Requirements (SR1-SR7)
    "SR1_IdentityBoundAuthorization",
    "SR2_DelegationDepthLimiting",
    "SR3_LeastPrivilegePropagation",
    "SR4_TemporalDecay",
    "SR5_ExecutionCountRevocation",
    "SR6_AggregationAwareGating",
    "SR7_ContinuousReEvaluation",
]
