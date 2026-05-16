"""
Aggregation Inference Detector.

Implements SR6 (Aggregation-Aware Gating): detects when individually-authorized
data accesses could, in combination, reveal information that no single access
would authorize.

This addresses the "mosaic effect" — the risk that combining low-sensitivity
data points can yield high-sensitivity insights. For example:
- Accessing salary data (medium sensitivity) ✓
- Accessing department data (low sensitivity) ✓
- Inferring individual compensation structure (high sensitivity) ✗

The detector tracks all data accesses within a scope (task, agent chain,
time window) and evaluates whether the combination creates an inference risk.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Sequence


# ---------------------------------------------------------------------------
# Sensitivity levels
# ---------------------------------------------------------------------------

class SensitivityLevel(int, Enum):
    """Data sensitivity classification levels."""
    PUBLIC = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class DataCategory(str, Enum):
    """Categories of data that might be accessed."""
    PERSONAL = "personal"           # PII
    FINANCIAL = "financial"         # Financial records
    HEALTH = "health"              # Health/medical data
    BEHAVIORAL = "behavioral"       # User behavior patterns
    INFRASTRUCTURE = "infrastructure"  # System config/secrets
    OPERATIONAL = "operational"     # Business operations
    ANALYTICS = "analytics"         # Derived analytics/metrics


# ---------------------------------------------------------------------------
# Data sensitivity label
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class DataSensitivityLabel:
    """Label describing the sensitivity of a data access.

    Each data access carries a label describing what category it belongs to
    and how sensitive it is. The detector uses these labels to compute
    aggregate inference risk.
    """
    category: DataCategory
    level: SensitivityLevel
    description: str = ""
    tag: str = ""                   # Unique tag for this specific data type

    def __lt__(self, other: DataSensitivityLabel) -> bool:
        return self.level < other.level

    def __le__(self, other: DataSensitivityLabel) -> bool:
        return self.level <= other.level


# ---------------------------------------------------------------------------
# Inference risk — the result of aggregation analysis
# ---------------------------------------------------------------------------

class InferenceRisk(str, Enum):
    """Level of inference risk from combining data accesses."""
    NONE = "none"           # No inference risk
    LOW = "low"             # Minor inference possible
    MEDIUM = "medium"       # Significant inference risk
    HIGH = "high"           # High inference risk — should block
    CRITICAL = "critical"   # Critical inference — must block


# ---------------------------------------------------------------------------
# Access record
# ---------------------------------------------------------------------------

@dataclass
class DataAccessRecord:
    """Record of a single data access."""
    record_id: str = field(default_factory=lambda: uuid.uuid4().hex[:10])
    agent_id: str = ""
    task_id: str = ""
    label: DataSensitivityLabel | None = None
    timestamp: float = field(default_factory=time.time)
    authorized: bool = True
    token_id: str = ""


# ---------------------------------------------------------------------------
# Inference rules — define when combinations create risk
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class InferenceRule:
    """A rule that defines when a combination of data categories creates risk.

    For example: PERSONAL + FINANCIAL → HIGH inference risk (can infer
    individual financial status).
    """
    categories: frozenset[DataCategory]
    combined_level: SensitivityLevel
    risk: InferenceRisk
    description: str = ""
    rule_id: str = field(default_factory=lambda: uuid.uuid4().hex[:8])


# ---------------------------------------------------------------------------
# Aggregation inference detector
# ---------------------------------------------------------------------------

class AggregationInferenceDetector:
    """Detects unauthorized data synthesis from individually-authorized accesses.

    Implements SR6 (Aggregation-Aware Gating) by:
      1. Tracking all data accesses within a scope
      2. Evaluating combination rules against access history
      3. Computing aggregate sensitivity levels
      4. Blocking access combinations that would create inference risk

    The detector operates at two levels:
      - Per-agent: checks if a single agent's accesses create risk
      - Cross-agent: checks if multiple agents in a delegation chain could
        combine their accesses to create risk
    """

    def __init__(
        self,
        max_individual_level: SensitivityLevel = SensitivityLevel.MEDIUM,
        max_aggregate_level: SensitivityLevel = SensitivityLevel.HIGH,
    ) -> None:
        self._access_log: list[DataAccessRecord] = []
        self._rules: list[InferenceRule] = []
        self._max_individual_level = max_individual_level
        self._max_aggregate_level = max_aggregate_level
        self._agent_accesses: dict[str, list[DataAccessRecord]] = {}
        self._task_accesses: dict[str, list[DataAccessRecord]] = {}

        # Register default inference rules
        self._register_default_rules()

    def _register_default_rules(self) -> None:
        """Register standard inference rules."""
        defaults = [
            InferenceRule(
                categories=frozenset({DataCategory.PERSONAL, DataCategory.FINANCIAL}),
                combined_level=SensitivityLevel.HIGH,
                risk=InferenceRisk.HIGH,
                description="Personal + Financial → can infer individual financial status",
            ),
            InferenceRule(
                categories=frozenset({DataCategory.PERSONAL, DataCategory.HEALTH}),
                combined_level=SensitivityLevel.CRITICAL,
                risk=InferenceRisk.CRITICAL,
                description="Personal + Health → can infer individual health status",
            ),
            InferenceRule(
                categories=frozenset({DataCategory.BEHAVIORAL, DataCategory.PERSONAL}),
                combined_level=SensitivityLevel.HIGH,
                risk=InferenceRisk.HIGH,
                description="Behavioral + Personal → can infer personal patterns",
            ),
            InferenceRule(
                categories=frozenset({DataCategory.FINANCIAL, DataCategory.HEALTH}),
                combined_level=SensitivityLevel.HIGH,
                risk=InferenceRisk.HIGH,
                description="Financial + Health → can infer insurance risk",
            ),
            InferenceRule(
                categories=frozenset({DataCategory.INFRASTRUCTURE, DataCategory.OPERATIONAL}),
                combined_level=SensitivityLevel.HIGH,
                risk=InferenceRisk.HIGH,
                description="Infrastructure + Operational → can infer system vulnerabilities",
            ),
            InferenceRule(
                categories=frozenset({DataCategory.ANALYTICS, DataCategory.PERSONAL}),
                combined_level=SensitivityLevel.MEDIUM,
                risk=InferenceRisk.MEDIUM,
                description="Analytics + Personal → can infer personal behavior patterns",
            ),
        ]
        self._rules.extend(defaults)

    def add_rule(self, rule: InferenceRule) -> None:
        """Register a custom inference rule."""
        self._rules.append(rule)

    def record_access(self, record: DataAccessRecord) -> InferenceRisk:
        """Record a data access and evaluate aggregation risk.

        Returns the inference risk level from this access combined with
        prior accesses.
        """
        self._access_log.append(record)

        # Index by agent and task
        self._agent_accesses.setdefault(record.agent_id, []).append(record)
        self._task_accesses.setdefault(record.task_id, []).append(record)

        # Evaluate risk
        return self.evaluate_risk(
            agent_id=record.agent_id,
            task_id=record.task_id,
        )

    def evaluate_risk(
        self,
        agent_id: str | None = None,
        task_id: str | None = None,
        additional_label: DataSensitivityLabel | None = None,
    ) -> InferenceRisk:
        """Evaluate aggregation inference risk for a given scope.

        Checks:
          1. Individual sensitivity: does any single access exceed max level?
          2. Combination risk: do combinations of categories trigger rules?
          3. Cumulative sensitivity: does the aggregate exceed threshold?
        """
        # Gather relevant accesses
        records: list[DataAccessRecord] = []
        if agent_id:
            records.extend(self._agent_accesses.get(agent_id, []))
        if task_id:
            task_recs = self._task_accesses.get(task_id, [])
            for r in task_recs:
                if r not in records:
                    records.append(r)
        if not records and not additional_label:
            return InferenceRisk.NONE

        # Collect categories and levels
        labels: list[DataSensitivityLabel] = [
            r.label for r in records if r.label is not None
        ]
        if additional_label:
            labels.append(additional_label)

        categories: set[DataCategory] = {l.category for l in labels}
        max_level = max((l.level for l in labels), default=SensitivityLevel.PUBLIC)

        # Check 1: Individual sensitivity exceeds max
        individual_risk = InferenceRisk.NONE
        if max_level > self._max_individual_level:
            individual_risk = InferenceRisk.HIGH

        # Check 2: Combination rules
        highest_rule_risk = InferenceRisk.NONE
        risk_order = [InferenceRisk.NONE, InferenceRisk.LOW, InferenceRisk.MEDIUM, InferenceRisk.HIGH, InferenceRisk.CRITICAL]
        for rule in self._rules:
            if rule.categories.issubset(categories):
                if risk_order.index(rule.risk) > risk_order.index(highest_rule_risk):
                    highest_rule_risk = rule.risk

        # Check 3: Cumulative sensitivity
        # If accessing 3+ categories and any is MEDIUM+, elevate risk
        cumulative_risk = InferenceRisk.NONE
        if len(categories) >= 3 and max_level >= SensitivityLevel.MEDIUM:
            if risk_order.index(highest_rule_risk) < risk_order.index(InferenceRisk.MEDIUM):
                cumulative_risk = InferenceRisk.MEDIUM

        # Take the maximum risk across all checks
        final_risk = InferenceRisk.NONE
        for r in [individual_risk, highest_rule_risk, cumulative_risk]:
            if risk_order.index(r) > risk_order.index(final_risk):
                final_risk = r

        return final_risk

    def check_access_allowed(
        self,
        agent_id: str,
        label: DataSensitivityLabel,
        task_id: str = "",
    ) -> tuple[bool, InferenceRisk, str]:
        """Pre-check whether a data access should be allowed.

        Returns (allowed, risk_level, reason).
        This is the gating function called at the authorization checkpoint.
        """
        # Evaluate risk with the proposed access
        risk = self.evaluate_risk(
            agent_id=agent_id if agent_id else None,
            task_id=task_id if task_id else None,
            additional_label=label,
        )

        if risk in (InferenceRisk.HIGH, InferenceRisk.CRITICAL):
            return False, risk, f"Access denied: {risk.value} aggregation inference risk"

        return True, risk, f"Access allowed: {risk.value} inference risk"

    def get_access_history(self, agent_id: str | None = None) -> list[DataAccessRecord]:
        """Get access history, optionally filtered by agent."""
        if agent_id:
            return list(self._agent_accesses.get(agent_id, []))
        return list(self._access_log)

    def get_categories_accessed(self, agent_id: str) -> set[DataCategory]:
        """Get all data categories accessed by an agent."""
        records = self._agent_accesses.get(agent_id, [])
        return {r.label.category for r in records if r.label is not None}

    def reset(self) -> None:
        """Clear all access tracking state."""
        self._access_log.clear()
        self._agent_accesses.clear()
        self._task_accesses.clear()
