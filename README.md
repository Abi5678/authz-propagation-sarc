# Authz Propagation × SARC

> **Authorization Propagation for SARC Runtime Governance.** Based on [arXiv:2605.05440](https://arxiv.org/abs/2605.05440) — Authorization Propagation for Non-Human Principals in Multi-Agent Systems (Krti Tallam, Kamiwaza AI, 2026).

## The Problem

SARC v0.1 provides runtime governance by compiling regulatory obligations into constraint enforcement sites, but lacks **formal authorization propagation** — the problem of maintaining authorization invariants as non-human principals retrieve data, delegate tasks, and synthesize results across changing boundaries.

The Authorization Propagation paper identifies three critical failure modes:

| Failure Mode | Description | Example |
|---|---|---|
| **Transitive Delegation Leak** | A → B → C where C exceeds A's intended scope | A grants read to B, B grants read+write to C |
| **Aggregation Inference** | Individually authorized accesses combine to reveal sensitive info | Agent reads salary data + department data → infers individual compensation |
| **Stale Authorization** | Tokens used after their authorization has expired | Agent continues operating with yesterday's credentials |

## The Solution

This prototype extends SARC v0.1 with a formal authorization propagation layer implementing the paper's **7 structural requirements**:

```
SR1: Identity-Bound Authorization    — Every token bound to a principal identity
SR2: Delegation Depth Limiting       — Transitive chains have max depth
SR3: Least-Privilege Propagation     — Delegation narrows, never widens
SR4: Temporal Decay                  — Permissions decay over time
SR5: Execution-Count Revocation      — Tokens expire after N uses
SR6: Aggregation-Aware Gating        — Combined data access risk detection
SR7: Continuous Re-Evaluation        — Authz re-checked at every boundary
```

### Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                    AUTHZ + SARC GOVERNED LOOP                    │
│                                                                  │
│  0. AUTHORIZATION CHECKPOINT (NEW)                               │
│     → Token validity (SR1, SR7)                                 │
│     → Delegation checks (SR2, SR3)                              │
│     → Temporal validity (SR4, SR5)                              │
│     → Aggregation inference (SR6)                               │
│     → DENY → action never reaches SARC                          │
│                                                                  │
│  1. PRE-ACTION GATE (SARC)                                      │
│     → Hard/soft constraint evaluation                           │
│                                                                  │
│  2. ACTION EXECUTION                                             │
│                                                                  │
│  3. POST-ACTION RE-CHECK (SR7)                                  │
│     → Continuous re-evaluation                                  │
│                                                                  │
│  4. POST-ACTION AUDIT (SARC)                                    │
│     → Compliance audit trail                                    │
└─────────────────────────────────────────────────────────────────┘
```

## Quick Start

```bash
cd agents/authz-propagation-sarc
python3.12 -m pytest tests/ -v
```

```python
from authz import (
    AuthorizationBus,
    AuthorizationPropagator,
    AuthorizationToken,
    CapabilityScope,
    AuthzGovernedAgentLoop,
    DataSensitivityLabel,
    DataCategory,
    SensitivityLevel,
)
from sarc.spec import ConstraintRegistry, ConstraintSpec

# 1. Set up authorization
propagator = AuthorizationPropagator()
root_token = propagator.issue_root_token(
    principal_id="manager",
    capabilities=frozenset({
        CapabilityScope.READ, CapabilityScope.WRITE,
        CapabilityScope.EXECUTE, CapabilityScope.DELEGATE,
    }),
    task_id="procurement_task",
    ttl_seconds=3600,
    max_executions=100,
)

# 2. Delegate to worker (least-privilege)
result = propagator.delegate(
    parent_token=root_token,
    target_agent="worker_1",
    capabilities=frozenset({CapabilityScope.READ, CapabilityScope.EXECUTE}),
    task_id="procurement_task",
)
worker_token = result.token

# 3. Set up SARC + Authz governance
registry = ConstraintRegistry()
loop = AuthzGovernedAgentLoop(registry=registry, agent_id="manager")

# 4. Run governed action
from sarc.agent_loop import AgentAction
authz_result = loop.step(
    AgentAction(action="purchase", params={"amount": 100}),
    token=worker_token,
    task_id="procurement_task",
)

# 5. Aggregation inference protection
from authz import InteractionBoundary
bus = AuthorizationBus()
bus.check(
    boundary=InteractionBoundary.DATA_ACCESS,
    agent_id="worker_1",
    token=worker_token,
    data_label=DataSensitivityLabel(
        category=DataCategory.PERSONAL,
        level=SensitivityLevel.MEDIUM,
    ),
    task_id="procurement_task",
)
# Second access to FINANCIAL data → DENIED (aggregation risk)
```

## Project Structure

```
authz/
├── __init__.py           # Public API
├── tokens.py             # Authorization tokens, delegation chains, capability scopes
├── propagation.py        # Authorization propagator, delegation policy
├── aggregation.py        # Aggregation inference detector, sensitivity labels
├── temporal.py           # Temporal validity enforcer, decay functions
├── bus.py                # Authorization enforcement bus, checkpoints
├── requirements.py       # SR1-SR7 structural requirement modules
└── integration.py        # SARC integration layer (AuthzGovernedAgentLoop)
tests/
├── __init__.py
└── test_authz_propagation.py   # 49 test cases
```

## Test Coverage

| Category | Tests | Status |
|---|---|---|
| Failure Mode 1: Transitive Delegation Leak | 3 | ✅ |
| Failure Mode 2: Aggregation Inference | 5 | ✅ |
| Failure Mode 3: Stale Authorization | 5 | ✅ |
| SR1: Identity-Bound Authorization | 4 | ✅ |
| SR2: Delegation Depth Limiting | 3 | ✅ |
| SR3: Least-Privilege Propagation | 2 | ✅ |
| SR4: Temporal Decay | 3 | ✅ |
| SR5: Execution-Count Revocation | 3 | ✅ |
| SR6: Aggregation-Aware Gating | 3 | ✅ |
| SR7: Continuous Re-Evaluation | 2 | ✅ |
| Authorization Bus | 4 | ✅ |
| SARC Integration | 3 | ✅ |
| Benchmark Overhead | 2 | ✅ |
| Token Lifecycle | 3 | ✅ |
| Decay Functions | 4 | ✅ |
| **Total** | **49** | **✅** |

## SARC v0.1 vs SARC + Authz Propagation

| Feature | SARC v0.1 | SARC + Authz Propagation |
|---|---|---|
| **Hard constraint enforcement** | ✅ Zero violations | ✅ Zero violations |
| **Soft constraint throttling** | ✅ 89.5% reduction | ✅ 89.5% reduction |
| **Authorization tokens** | ❌ | ✅ Identity-bound, invocation-bound |
| **Delegation tracking** | ❌ Basic propagation | ✅ Full chain with depth limiting |
| **Least-privilege delegation** | ❌ | ✅ SR3: narrowing only |
| **Temporal validity** | ❌ | ✅ Decay functions, grace periods |
| **Execution-count revocation** | ❌ | ✅ Token exhaustion |
| **Aggregation inference** | ❌ | ✅ Mosaic effect detection |
| **Continuous re-evaluation** | ❌ | ✅ SR7 at every boundary |
| **Authorization overhead** | N/A | < 15% (measured) |

## Design Decisions

### 1. Authorization Before SARC
Authorization checks run **before** SARC's governance gates. If authorization denies, the action never reaches SARC. This prevents unauthorized agents from even entering the constraint evaluation pipeline.

### 2. Tokens as First-Class Objects
Authorization tokens are first-class objects carrying identity, capabilities, delegation chain, temporal validity, and execution counts. This makes authorization auditable and reproducible.

### 3. Composable SR Modules
Each structural requirement is a pluggable module with a `check(context) → (bool, details)` interface compatible with SARC's ConstraintSpec predicate protocol. They can be used standalone or composed via the Authorization Bus.

### 4. Aggregation-Aware Recording
The Authorization Bus records every data access through its detector, building a cumulative view of what each agent has accessed. This enables the mosaic effect detection that catches combinations of individually-safe accesses.

### 5. Graceful Degradation
Weak tokens (below decay threshold) still pass but with conditions. Grace periods allow one final use. This prevents hard failures from minor timing issues while maintaining security boundaries.

## Citation

```bibtex
@article{tallam2026authz,
  title={Authorization Propagation for Non-Human Principals in Multi-Agent Systems},
  author={Krti Tallam},
  institution={Kamiwaza AI},
  year={2026},
  note={arXiv:2605.05440}
}
```

## License

MIT
