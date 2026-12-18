# KinHook contributor guide

## Start here

- Read the [founding charter](Docs/KinHook_Project_Overview_and_Founding_Charter.pdf) for the project scope, roadmap, and open decisions.
- Read the [research paper](Docs/KinHook_Research_Paper_Scoped_Runtime_Interventions.pdf) for prior art, proposed semantics, and the experimental plan. Editable Word copies are in `Docs/`.

KinHook is a single-repository Windows x86/x64 project for game cinematics, engine tooling, and runtime analysis. It explores how independent tools can observe and temporarily influence a native runtime while making ownership, scope, conflicts, and release explicit.

## Current phase

Phase 0 is research. The Scoped Cooperative Intervention Contract and Handoff, Demand, and Observation Leases are working proposals. Keep API names, the C++ standard, dependencies, and licensing open until the relevant research or build experiments inform a decision.

- Record what prior art already supports, what gap remains, and what comparison could demonstrate an improvement. Use OpenCAGE RuntimeUtils as direct prior art for camera handoffs and shared resource requests.
- Define the first handoff experiment around a controlled synthetic harness. Specify which state each owner can modify, how competing requests are resolved, and how intervening engine updates are preserved. Cover callback lifetime and safe release when deciding what the experiment must prove.
- Use MGSV-MVM as the planned first x64 integration candidate and T6Iris as the x86 reference. Establish each application's existing behavior before proposing changes, and compare any integration against a measurable baseline.

## Verification

The starting workspace contains the founding documents. There are currently no build, test, or lint commands. When adding executable code, document how to build and verify it for the architectures it supports. Report synthetic results and live integration evidence separately.
