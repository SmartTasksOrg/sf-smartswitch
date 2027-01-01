# sf-smartswitch — a quorum kill switch for agent fleets — coordinated, signed, verifiable

**Halt a fleet of agents under signed, sequenced certificates — a kill switch no single rogue node can ignore.**

```
pip install sf-smartswitch        # one command · imports out of the box
```

Keywords: agent kill switch · fleet halt · quorum coordination · signed certificates · emergency stop · rogue agent containment · coordinated shutdown · tamper-evident control.

🏛 **Maps to:** NIST AI RMF MANAGE · ISO 42001 · EU AI Act Art.14 — supporting technical controls + audit evidence, **not** a compliance product (see COMPLIANCE-CROSSWALK.md; not legal advice).

---

<!-- smarttasks-stackmap -->
## ðŸ§± Where this fits in the stack

Position of **sf-smartswitch** in the SmartTasks / IAIso dependency graph, derived from the repos' own manifests. Full map: [dependency & link matrix](https://github.com/SmartTasksOrg/IAISO/blob/main/IAIso/DEPENDENCY_MATRIX.md).

**Supporting repos it depends on (upstream):** none declared â€” this repo stands alone at the base of its chain.

**Dependent repos that build on it (downstream):** none declared yet.

```mermaid
flowchart TD
  sf_smartswitch([sf-smartswitch]):::self
  fam([SmartTasks / IAIso family]) -.composes with.- sf_smartswitch
  classDef self fill:#0b6,stroke:#073,color:#fff;
```
<!-- /smarttasks-stackmap -->

## 🔎 Symptoms you may be seeing

- You can **stop one agent but not coordinate a fleet-wide halt**.
- A **rogue node could ignore** an uncoordinated stop command.
- Stop commands are **unsigned/unsequenced** — forgeable or replayable.
- There's **no verifiable record** that the halt actually propagated.

## 👥 Who this is for

Platform/safety teams who need a trustworthy, fleet-wide emergency stop for autonomous agents.

## ⚠️  The problem

A kill switch only one node respects is not a kill switch. Halting a fleet needs signed, sequenced certificates the whole fleet verifies — so a stop can't be forged, replayed, or ignored.

## 🔥  The risk

| if this happens … | area | unchecked |
|---|---|:--:|
| uncoordinated stop | fleet control | ✕ partial |
| unsigned command | integrity | ✕ forgeable |
| no propagation proof | audit | ✕ unverifiable |

## ✅  The solution

```python
# signed, sequenced fleet state transitions (quorum kill switch)
from sf_smartswitch import Coordinator, apply, State
# see sf_smartswitch.demo.run() for an end-to-end signed-halt walkthrough
```

## 🔌  Snaps into your stack

| you have | the one line |
|---|---|
| the fleet | `Coordinator(fleet, coordinator_seed=…)` |
| a state transition | `apply(state, cert, at_ms)` — verifies the signed cert |
| each node | `Agent(url, token, fleet, agent_id)` |
| a halt | `Halted` state, verifiable by every node |

## ▶  Reproduce *your* symptom in 60 seconds

```
python -m pytest tests/test_symptoms.py -q
python tests/test_symptoms.py
```

## 🔬  Proof

```
 ✓ imports out of the box
 ✓ state transitions require signed, sequenced certificates
 ✓ symptom tests pass — the shipped signed-halt demo runs end to end
```

## 🧩 The rest of the stack — this is one control; the family is the moat

| the gap this package doesn't close alone | the sibling that does |
|---|---|
| attest the nodes | **sf-smarthardwareguard** |
| the fleet pressure trigger | **sf-smartfabric** |
| score / gate the actions | **sf-smartgate** |

Closure is a property of the **stack** (24 installable packages + `iaiso-layer0-governor`, the out-of-process Layer-0 enforcer) plus the infra you run (egress proxy, the hypervisor/KVM host) — not of any single package.

Part of the IAIso / Smart family. Apache-2.0.

<!-- smarttasks-funding -->
## Supporting this work

Open-source work from **[SmartTasks.Cloud](https://smarttasks.cloud)**. We give back about 80% of
what we learn building SmartTasks - the vetted registry, [IAIso](https://github.com/SmartTasksOrg/IAISO)
and SmartFabric - as free, open tools, and we're for keeping a **human in the loop (HITL)**. Two ways
to keep it going:

- **[Fund the work](https://smarttasks.cloud/open-source)** - one-time or monthly, any amount helps
  keep these tools free. Already a monthly supporter? [Manage it here](https://smarttasks.cloud/open-source/manage).
- **[Rep the crew that keeps a human in the loop](https://smarttasks.cloud/shop)** - HITL merch
  (print-on-demand, U.S. shipping). The badge; the mission is the point.

Prefer not to spend anything? Sign up for updates on the same page - and share the work.
