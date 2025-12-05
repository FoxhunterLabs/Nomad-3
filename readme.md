________________________________________
Nomad 3 — Deterministic Autonomy Governor (Single-File Edition)
Nomad 3 is a single-file, deterministic autonomy governance engine with strict safety envelopes, human-gated overrides, and hash-chained audit logs.
It separates world state, policy, and decision logic to guarantee transparent, reproducible, certifiable autonomous behavior across any domain.
No machine learning.
No probabilistic inference.
No opaque behavior.
Just deterministic rules, explicit constraints, human authority, and tamper-evident audits.
________________________________________
🔧 Core Capabilities
Deterministic Decision Engine
•	Pure function: (world, policy, mode) → proposal
•	Fully explainable justification chains
•	Reproducible ticks with bounded latency
Safety Invariant Kernel
•	Drift/stability envelopes for LIVE mode
•	Tick duration limits (overrun detection)
•	Pre/post invariant checks
•	Automatic escalation on boundary conditions
Human-Gated Overrides
•	Supervisor approval required near safety boundaries
•	Pending gate objects with approval/denial
•	Overrides logged as first-class audit events
Policy-Driven Behavior
•	YAML policies define envelopes, actions, allowed modes
•	Policy hashes enforced at startup
•	Signing-ready structure for trusted autonomy
Hash-Chained Audit Log
•	Every tick generates a cryptographically linked record
•	Tamper-evident chain with root hash exposed via API
•	Supports replay, analysis, and certification workflows
Single-File Architecture
Everything — world model, safety kernel, engine, invariants, audit, REST API — lives in one app.py.
Easy to read, fork, extend, or embed into hardware/simulators.
________________________________________
🚀 Quick Start
1. Install dependencies
pip install flask pydantic PyYAML
2. Configure
Set your environment variables:
export NOMAD_CONFIG=configs/nomad.yaml
export GOVERNOR_MODE=shadow  # shadow | training | live
3. Run
python app.py
Server runs at:
http://localhost:8080
________________________________________
🌐 REST API
Endpoint	Description
GET /health	System + policy status
GET /state	Current world model
POST /tick	Advance one deterministic timestep
GET /decision	Last decision
POST /override	Approve/deny human-gate request
GET /policy	Active policy + hash
Example tick:
curl -X POST http://localhost:8080/tick \
     -H "Content-Type: application/json" \
     -d '{"vehicle": {"drift": 10, "stability": 95}}'
________________________________________
🧠 Modes
Mode	Behavior
shadow	No actuation; proposal-only simulation
training	Unsafe proposals allowed; constrained outcomes
live	Strict invariants; governance enforced at runtime
________________________________________
🏛️ Philosophy
Determinism — Systems should behave predictably and be replayable.
Human Authority — A supervisor can always override a decision.
Traceability — Every action is justified and logged.
Explicit Boundaries — Safety envelopes are first-class citizens.
Nomad 3 demonstrates how autonomy can be built responsibly and auditably, without opaque inference or black-box behavior.
________________________________________
📁 Repository Layout
Although Nomad 3 ships as a single-file engine, you still provide config + policies:
app.py                    # Full Nomad 3 system
configs/
  nomad.yaml              # Global config
  policies/
    urban_demo_v3.yaml    # Policy envelope
runs/                     # Audit logs + world state snapshots
________________________________________
🧩 Why Nomad 3 Exists
Modern autonomy systems are often opaque, statistical, and hard to govern.
Nomad 3 is a counter-example: a fully inspectable, deterministic, human-centered autonomy kernel that:
•	is trivial to audit,
•	can be certified,
•	never behaves outside its policy,
•	and always tells you why it acted.
________________________________________
📄 License
MIT License
________________________________________
