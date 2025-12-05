from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field, asdict
from enum import Enum
from pathlib import Path
from time import monotonic_ns
from typing import Any, Dict, List, Optional, Tuple

import yaml
from flask import Flask, Blueprint, jsonify, request
from pydantic import BaseModel, Field, ValidationError


# -----------------------------
# Configuration & Modes
# -----------------------------


DEFAULT_CONFIG_PATH = "configs/nomad.yaml"


class GovernorMode(str, Enum):
    SHADOW = "shadow"
    TRAINING = "training"
    LIVE = "live"


# -----------------------------
# Policy Models & Loading
# -----------------------------


class PolicyMetadata(BaseModel):
    id: str
    version: str
    author: str
    created_at: str
    scope: str
    mode_allow: List[str]


class PolicyEnvelope(BaseModel):
    metadata: PolicyMetadata
    signing: Dict[str, Any]
    envelope: Dict[str, Any]
    actions: Dict[str, Dict[str, Any]]
    escalation: Dict[str, Any]
    policy_hash: str = Field(...)

    @property
    def id(self) -> str:
        return self.metadata.id


def _hash_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(8192):
            h.update(chunk)
    return h.hexdigest()


def load_policy(path: str, mode: GovernorMode) -> PolicyEnvelope:
    policy_path = Path(path)
    if not policy_path.exists():
        raise FileNotFoundError(f"Policy file not found: {policy_path}")

    policy_hash = _hash_file(policy_path)
    raw = yaml.safe_load(policy_path.read_text(encoding="utf-8"))

    try:
        metadata = PolicyMetadata(**raw["metadata"])
    except ValidationError as e:
        raise ValueError(f"Invalid policy metadata: {e}") from e

    if mode.value not in metadata.mode_allow:
        raise ValueError(
            f"Policy {metadata.id} does not allow mode '{mode.value}'. "
            f"Allowed modes: {metadata.mode_allow}"
        )

    envelope = PolicyEnvelope(
        metadata=metadata,
        signing=raw.get("signing", {}),
        envelope=raw.get("envelope", {}),
        actions=raw.get("actions", {}),
        escalation=raw.get("escalation", {}),
        policy_hash=policy_hash,
    )
    return envelope


# -----------------------------
# World & State
# -----------------------------


@dataclass
class VehicleState:
    drift: float = 0.0               # e.g. lateral deviation
    stability: float = 100.0         # 0–100
    last_action: Optional[str] = None
    last_justification: Optional[List[Dict[str, Any]]] = None


@dataclass
class HumanGateRequest:
    id: str
    proposal: Dict[str, Any]
    status: str = "pending"          # pending | approved | denied
    reason: Optional[str] = None


@dataclass
class World:
    tick_index: int = 0
    mode: str = "shadow"
    vehicle: VehicleState = field(default_factory=VehicleState)
    pending_gate: Optional[HumanGateRequest] = None
    last_decision: Optional[Dict[str, Any]] = None
    events: List[Dict[str, Any]] = field(default_factory=list)
    data_dir: str = "runs"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tick_index": self.tick_index,
            "mode": self.mode,
            "vehicle": asdict(self.vehicle),
            "pending_gate": asdict(self.pending_gate) if self.pending_gate else None,
            "last_decision": self.last_decision,
            "events": self.events[-50:],  # last N events for API
        }

    def log_event(self, event_type: str, payload: Dict[str, Any]) -> None:
        self.events.append(
            {"type": event_type, "payload": payload, "tick": self.tick_index}
        )


def init_world(data_dir: str, mode: GovernorMode) -> World:
    Path(data_dir).mkdir(parents=True, exist_ok=True)
    world = World(mode=mode.value, data_dir=data_dir)
    world.log_event("world_initialized", {"mode": mode.value})
    return world


# -----------------------------
# Audit Log (Hash-Chained)
# -----------------------------


@dataclass
class AuditLog:
    log_dir: Path
    log_file: Path
    last_hash: str = "0" * 64

    @classmethod
    def create(cls, base_dir: str) -> "AuditLog":
        log_dir = Path(base_dir)
        log_dir.mkdir(parents=True, exist_ok=True)
        log_file = log_dir / "audit.jsonl"

        last_hash = "0" * 64
        if log_file.exists():
            with log_file.open("r", encoding="utf-8") as f:
                for line in f:
                    try:
                        entry = json.loads(line)
                        last_hash = entry.get("hash", last_hash)
                    except json.JSONDecodeError:
                        continue

        return cls(log_dir=log_dir, log_file=log_file, last_hash=last_hash)

    def append(self, event_type: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        entry = {
            "prev_hash": self.last_hash,
            "event_type": event_type,
            "payload": payload,
        }
        h = hashlib.sha256(
            json.dumps(entry, sort_keys=True).encode("utf-8")
        ).hexdigest()
        entry["hash"] = h
        with self.log_file.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
        self.last_hash = h
        return entry

    def current_root(self) -> str:
        return self.last_hash


# -----------------------------
# Invariants & Safety Envelopes
# -----------------------------


@dataclass
class InvariantSet:
    max_drift_live: float
    min_stability_live: float
    max_tick_ns: int


def build_invariants(policy: PolicyEnvelope, max_tick_ns: int) -> InvariantSet:
    env = policy.envelope
    return InvariantSet(
        max_drift_live=float(env.get("drift_max_live", 60.0)),
        min_stability_live=float(env.get("stability_min_live", 50.0)),
        max_tick_ns=max_tick_ns,
    )


def check_invariants(world: World, invariants: InvariantSet, mode: GovernorMode) -> List[str]:
    violations: List[str] = []

    if mode == GovernorMode.LIVE:
        if world.vehicle.drift > invariants.max_drift_live:
            violations.append("drift_exceeds_live_max")
        if world.vehicle.stability < invariants.min_stability_live:
            violations.append("stability_below_live_min")

    return violations


# -----------------------------
# Kernel Context
# -----------------------------


@dataclass
class KernelContext:
    mode: GovernorMode
    world: World
    policy: PolicyEnvelope
    invariants: InvariantSet
    audit: AuditLog
    config: Dict[str, Any]


# -----------------------------
# Decision Engine (Deterministic)
# -----------------------------


def evaluate(
    world: World,
    policy: PolicyEnvelope,
    mode: GovernorMode,
    external_inputs: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Pure function: (world, policy, mode, external_inputs) -> proposal.
    No randomness, no side effects beyond deterministic state updates.
    """

    # Allow external inputs to nudge vehicle state deterministically (e.g., from sensors)
    vehicle_state_updates = external_inputs.get("vehicle", {})
    if isinstance(vehicle_state_updates, dict):
        # Defensive, clamped updates
        if "drift" in vehicle_state_updates:
            try:
                world.vehicle.drift = float(vehicle_state_updates["drift"])
            except (TypeError, ValueError):
                pass
        if "stability" in vehicle_state_updates:
            try:
                world.vehicle.stability = float(vehicle_state_updates["stability"])
            except (TypeError, ValueError):
                pass

    drift = world.vehicle.drift
    stability = world.vehicle.stability
    actions = policy.actions

    chosen_action = "stop_safe"
    reason_chain: List[Dict[str, Any]] = []

    # Normal
    normal = actions.get("normal")
    if normal:
        if drift <= normal["drift_max"] and stability >= normal["stability_min"]:
            chosen_action = "normal"
            reason_chain.append(
                {
                    "rule": "normal_envelope",
                    "drift": drift,
                    "stability": stability,
                    "thresholds": normal,
                }
            )

    # Cautious
    if chosen_action == "stop_safe":
        cautious = actions.get("cautious")
        if cautious:
            if drift <= cautious["drift_max"] and stability >= cautious["stability_min"]:
                chosen_action = "cautious"
                reason_chain.append(
                    {
                        "rule": "cautious_envelope",
                        "drift": drift,
                        "stability": stability,
                        "thresholds": cautious,
                    }
                )

    # Fallback stop_safe
    if chosen_action == "stop_safe":
        stop_safe = actions.get("stop_safe", {})
        reason_chain.append(
            {
                "rule": "fallback_stop_safe",
                "drift": drift,
                "stability": stability,
                "thresholds": stop_safe,
            }
        )

    # Human gate: near live boundary
    requires_human_gate = False
    if mode == GovernorMode.LIVE:
        live_env = policy.envelope
        stability_min_live = float(live_env.get("stability_min_live", 50))
        guard_band = 5.0
        if stability < stability_min_live + guard_band:
            requires_human_gate = True
            reason_chain.append(
                {
                    "rule": "near_live_stability_boundary",
                    "stability": stability,
                    "stability_min_live": stability_min_live,
                    "guard_band": guard_band,
                }
            )

    proposal = {
        "action": chosen_action,
        "justification": reason_chain,
        "requires_human_gate": requires_human_gate,
    }
    return proposal


# -----------------------------
# Enforcement & Human Gating
# -----------------------------


def enforce_proposal(ctx: KernelContext, proposal: Dict[str, Any]) -> Dict[str, Any]:
    """
    Enforce mode rules and human gates on the proposal.
    """
    mode = ctx.mode
    action = proposal["action"]
    justification = proposal.get("justification", [])
    requires_human_gate = proposal.get("requires_human_gate", False)

    effective_action = action

    # Shadow mode: never actuate, only simulate
    if mode == GovernorMode.SHADOW:
        effective_action = "none"
        justification.append(
            {"rule": "shadow_mode", "note": "no actuation; proposals are simulated only"}
        )

    # Human gating: if required and not yet approved, hold action
    human_gate_id: Optional[str] = None
    if requires_human_gate and mode != GovernorMode.SHADOW:
        if ctx.world.pending_gate is None or ctx.world.pending_gate.status != "pending":
            # create new request
            human_gate_id = os.urandom(8).hex()
            ctx.world.pending_gate = HumanGateRequest(
                id=human_gate_id,
                proposal={"action": action, "justification": justification},
            )
            ctx.world.log_event(
                "human_gate_requested",
                {"human_gate_id": human_gate_id, "proposal": ctx.world.pending_gate.proposal},
            )
            ctx.audit.append(
                "human_gate_requested",
                {"human_gate_id": human_gate_id, "proposal": ctx.world.pending_gate.proposal},
            )
        else:
            # reuse existing pending gate
            human_gate_id = ctx.world.pending_gate.id

        # until approved, the effective action is a safe hold
        effective_action = "hold_for_approval"
        justification.append(
            {
                "rule": "human_gate_pending",
                "note": "action held pending supervisor approval",
                "human_gate_id": human_gate_id,
            }
        )

    decision = {
        "action": effective_action,
        "proposed_action": action,
        "justification": justification,
        "requires_human_gate": requires_human_gate,
        "human_gate_id": human_gate_id,
        "mode": mode.value,
    }
    return decision


def apply_override(ctx: KernelContext, gate_id: str, approved: bool, reason: str) -> Dict[str, Any]:
    """
    Approve/deny a human-gate proposal. This does not retroactively change past ticks,
    but records the override as a first-class event & audit entry.
    """
    gate = ctx.world.pending_gate
    if gate is None or gate.id != gate_id:
        return {
            "override_applied": False,
            "error": "no_matching_gate",
            "gate_id": gate_id,
        }

    gate.status = "approved" if approved else "denied"
    gate.reason = reason

    ctx.world.log_event(
        "human_gate_override",
        {"gate_id": gate_id, "approved": approved, "reason": reason},
    )
    ctx.audit.append(
        "human_gate_override",
        {"gate_id": gate_id, "approved": approved, "reason": reason},
    )

    # Once resolved, clear pending gate
    ctx.world.pending_gate = None

    return {
        "override_applied": True,
        "gate_id": gate_id,
        "approved": approved,
        "reason": reason,
    }


# -----------------------------
# Deterministic Tick
# -----------------------------


def tick_once(ctx: KernelContext, external_inputs: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """
    Deterministic tick:
    - evaluate proposal
    - enforce mode + gates
    - check invariants and tick duration
    - update world & audit
    """
    external_inputs = external_inputs or {}

    start_ns = monotonic_ns()

    # Evaluate & enforce
    proposal = evaluate(ctx.world, ctx.policy, ctx.mode, external_inputs)
    decision = enforce_proposal(ctx, proposal)

    end_ns = monotonic_ns()
    duration_ns = end_ns - start_ns

    # Update world
    ctx.world.tick_index += 1
    ctx.world.last_decision = decision
    ctx.world.vehicle.last_action = decision["action"]
    ctx.world.vehicle.last_justification = decision.get("justification")

    # Invariants
    violations = check_invariants(ctx.world, ctx.invariants, ctx.mode)

    if duration_ns > ctx.invariants.max_tick_ns:
        violations.append("tick_overrun")
        ctx.world.log_event("tick_overrun", {"duration_ns": duration_ns})

    if violations:
        ctx.world.log_event("invariant_violation", {"violations": violations})
        decision["violations"] = violations

    # Audit log
    ctx.audit.append(
        event_type="tick",
        payload={
            "tick_index": ctx.world.tick_index,
            "duration_ns": duration_ns,
            "decision": decision,
            "world_snapshot": ctx.world.to_dict(),
        },
    )

    decision["tick_index"] = ctx.world.tick_index
    decision["duration_ns"] = duration_ns
    decision["audit_root"] = ctx.audit.current_root()
    return decision


# -----------------------------
# Config Loading & Kernel Setup
# -----------------------------


def load_config(path: Optional[str]) -> Dict[str, Any]:
    cfg_path = Path(path or DEFAULT_CONFIG_PATH)
    if not cfg_path.exists():
        raise FileNotFoundError(f"Config file not found: {cfg_path}")
    with cfg_path.open("r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def resolve_mode(env_mode: Optional[str], cfg: Dict[str, Any]) -> GovernorMode:
    cfg_mode = cfg.get("nomad", {}).get("mode", "shadow").lower()
    raw_mode = (env_mode or cfg_mode).lower()
    if raw_mode not in {"shadow", "training", "live"}:
        raw_mode = "shadow"
    return GovernorMode(raw_mode)


def create_kernel() -> Tuple[KernelContext, Dict[str, Any]]:
    # 1. Config
    config_path = os.getenv("NOMAD_CONFIG", DEFAULT_CONFIG_PATH)
    cfg = load_config(config_path)

    # 2. Mode
    env_mode = os.getenv("GOVERNOR_MODE")
    mode = resolve_mode(env_mode, cfg)

    # 3. Policy
    nomad_cfg = cfg.get("nomad", {})
    policy_file = nomad_cfg.get("policy_file", "configs/policies/urban_demo_v3.yaml")
    policy = load_policy(policy_file, mode)

    # 4. World & audit
    data_dir = nomad_cfg.get("data_dir", "runs")
    world = init_world(data_dir, mode)
    audit = AuditLog.create(base_dir=data_dir)

    # 5. Invariants
    max_tick_ns = int(nomad_cfg.get("max_tick_ns", 50_000_000))
    invariants = build_invariants(policy, max_tick_ns=max_tick_ns)

    # 6. Kernel context
    ctx = KernelContext(
        mode=mode,
        world=world,
        policy=policy,
        invariants=invariants,
        audit=audit,
        config=cfg,
    )
    return ctx, cfg


# -----------------------------
# Flask REST API
# -----------------------------


def create_app() -> Flask:
    app = Flask(__name__)

    ctx, cfg = create_kernel()
    app.config["NOMAD_CONFIG"] = cfg
    app.config["GOVERNOR_MODE"] = ctx.mode.value

    bp = Blueprint("api", __name__)

    @bp.get("/health")
    def health() -> Tuple[Any, int]:
        return (
            jsonify(
                {
                    "status": "ok",
                    "mode": ctx.mode.value,
                    "policy_id": ctx.policy.id,
                    "policy_hash": ctx.policy.policy_hash,
                    "audit_root": ctx.audit.current_root(),
                }
            ),
            200,
        )

    @bp.get("/state")
    def state() -> Tuple[Any, int]:
        return (
            jsonify(
                {
                    "mode": ctx.mode.value,
                    "world": ctx.world.to_dict(),
                    "policy_id": ctx.policy.id,
                }
            ),
            200,
        )

    @bp.post("/tick")
    def tick() -> Tuple[Any, int]:
        external_inputs = request.get_json(silent=True) or {}
        decision = tick_once(ctx, external_inputs)
        return jsonify(decision), 200

    @bp.get("/decision")
    def last_decision() -> Tuple[Any, int]:
        if ctx.world.last_decision is None:
            return jsonify({"error": "no_decisions_yet"}), 404
        return jsonify(ctx.world.last_decision), 200

    @bp.post("/override")
    def override() -> Tuple[Any, int]:
        payload = request.get_json(silent=True) or {}
        gate_id = payload.get("gate_id")
        if not isinstance(gate_id, str):
            return jsonify({"error": "gate_id_required"}), 400
        approved = bool(payload.get("approved", False))
        reason = str(payload.get("reason", ""))
        result = apply_override(ctx, gate_id, approved, reason)
        status = 200 if result.get("override_applied") else 404
        return jsonify(result), status

    @bp.get("/policy")
    def policy() -> Tuple[Any, int]:
        return (
            jsonify(
                {
                    "metadata": ctx.policy.metadata.model_dump(),
                    "envelope": ctx.policy.envelope,
                    "actions": ctx.policy.actions,
                    "escalation": ctx.policy.escalation,
                    "policy_hash": ctx.policy.policy_hash,
                }
            ),
            200,
        )

    app.register_blueprint(bp, url_prefix="/")
    return app


# -----------------------------
# Main
# -----------------------------


if __name__ == "__main__":
    flask_app = create_app()
    cfg = flask_app.config["NOMAD_CONFIG"]["nomad"]
    host = cfg.get("host", "0.0.0.0")
    port = int(cfg.get("port", 8080))
    flask_app.run(host=host, port=port, debug=False)
