# Authz Propagation × SARC Builder

## Mission
Build a prototype integrating Authorization Propagation (arXiv:2605.05440) identity governance into the SARC runtime governance framework. This addresses the critical gap in SARC v0.1: no formal authorization enforcement across agent delegation chains.

## Background
SARC v0.1 provides runtime governance by compiling regulatory obligations into constraints, but lacks formal authorization propagation — the problem of maintaining authorization invariants as non-human principals retrieve data, delegate tasks, and synthesize results across changing boundaries.

The Authorization Propagation paper (Krti Tallam, Kamiwaza AI, May 2026) formalizes:
- **Three sub-problems**: transitive delegation, aggregation inference, temporal validity
- **Seven structural requirements** for authorization architectures in MAS
- **Production evidence** from an enterprise AI platform
- **Key insight**: identity governance must be infrastructure, evaluated continuously at every interaction boundary

Existing related work:
- **AgentLair** (HN): credential vault for agents, supply-chain attack prevention
- **IETF draft-diaconu-agents-authz-info-sharing-00**: standards-track authz sharing for agents
- **CoSAI WS4 Issue #50**: Trust-Aware Dataplane proposal

## Build Specification

### Phase 1: Authz Propagation Layer for SARC (v0.1)

1. **Authorization Propagation Model**
   - Implement transitive delegation tracking (agent A → B → C chains)
   - Aggregation inference detection (prevent unauthorized data synthesis)
   - Temporal validity enforcement (permissions decay over time)
   
2. **SARC Integration Points**
   - Extend SARC's constraint compilation to include authorization constraints
   - Add authorization checks to SARC's runtime governance loop
   - Implement the 7 structural requirements as pluggable governance modules

3. **Authorization Enforcement Bus**
   - Every agent interaction boundary gets an authorization checkpoint
   - Capability tokens are invocation-bound (scoped to task + agent pair)
   - Execution-count revocation (tokens expire after N uses or T time)

4. **Testing & Validation**
   - Reproduce the 3 failure modes from the paper (transitive delegation leak, aggregation inference, stale authorization)
   - Benchmark overhead of authorization checks on SARC governance
   - Write test suite with ≥20 test cases covering all 7 structural requirements

### Deliverables
- `authz-propagation-sarc/` — full prototype with source, tests, and README
- Integration report documenting SARC extension points and performance overhead
- Comparison table: SARC v0.1 baseline vs SARC + Authz Propagation

### Constraints
- Must build on top of existing SARC v0.1 prototype in `agents/sarc-governance-builder/`
- Follow TypeScript patterns from SARC prototype
- Document all design decisions and rationale
- All tests must pass

### Success Criteria
- All 3 failure modes from the paper prevented
- Authorization overhead < 15% on SARC governance operations
- 7/7 structural requirements implemented
- Test suite passes with ≥20 cases
