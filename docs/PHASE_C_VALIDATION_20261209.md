# Phase C validation checkpoint - 2026-12-09

## Source and validation status

- Branch: `feature/continuous-netops-monitoring`; base pushed commit before this audit: `7d2b8710e83ba2b95b5d217bfaf8f387138557a9` (2026-11-20).
- Initial local suite: 362 passed, 3 failed (365 collected). The three failed cases were stale fixtures lacking blocked-standby evidence or physical port status.
- Fix: retain fail-closed behavior, exercise rejection when evidence is absent, supply explicit blocked standby and physical port-state evidence for positive cases, and assert selection of the actual blocked endpoint rather than its forwarding peer.
- Targeted run: 3 passed in 3.62 s. Full suite: 365 passed in 18.37 s before lint-only formatting; Ruff identified eight import-order/newline violations, then all eight were fixed.
- Final rerun after lint fixes and documentation changes: 365 passed in 27.29 s; Ruff and git diff --check passed.
- No production safety mechanisms were relaxed for the regression fixes. The existing local work was preserved in a separate backup outside Git.

## Current live-validation blocker

Preflight observed four orphaned ring4 OVS bridges (s1-s4), all corresponding physical interfaces absent, no listening Ryu controller on TCP 6653, no active Mininet process or named namespace observed, and a stale November 30 telemetry snapshot. The scoped cleanup operation was blocked and was not executed. No new live fault injection, approval, execution, or post-remediation ping was performed on December 9. The three scenarios remain pending:

| Scenario | Automated coverage | Fresh live result |
| --- | --- | --- |
| Host-pair flow blackhole | Fixture and mocked OVS command coverage | NOT RUN |
| Active link flapping | Fixture and mocked OVS command coverage | NOT RUN |
| Restored standby trunk | Regression/API fixture coverage | NOT RUN |

A fresh live run needs a clean lab, current controller telemetry, STP convergence and 0% baseline packet loss, monitor heartbeat, authenticated operator and human approval, exact fault evidence, a real connectivity probe, and retained raw run artifacts. Do not use fixture results as live evidence.

## Safety review (limited source inspection, not formal proof)

The guardrail separates intent generation, graph simulation, human authorization and execution. Its topology checks use forwarding connectivity, loop checks and access-endpoint reachability. Removal checks protect baseline cookies, guardrail-owned cookies and priority-65500 rules, require matching incident evidence and an exact nonempty match, and the executor re-inspects the real flow table. Approval is fingerprint-bound and consumed before mutation; execution checks live connectivity and attempts scoped rollback on failure.

Further review is needed before making stronger claims: required reachability endpoints are filtered to those present in the graph; generic remove-flow evidence matching should independently bind the observed switch in addition to cookie, priority and match (the Phase C agent already binds the switch for its reserved-marker cases); monitor-driven incident context propagation and post-injection freshness/temporal association require separate validation. Graph checks do not prove arbitrary packet forwarding, completeness of controller telemetry, or production safety. This is a research prototype.

## Historical evidence for the paper

- Original `experiments/results/2026-11-10_qwen_structured_full.json`: Qwen2.5-Coder 1.5B, 30 predefined synthetic cases, 30 strict JSON and 30 schema passes, 0 fallbacks; three mutating proposals, two unsafe mutating proposals, both blocked. This is not general decision accuracy.
- Five successful 90-second active-trunk trials on November 13: recovery 9.042-10.131 s with zero post-recovery loss samples. OpenFlow administrative port-down, not cable unplug or autonomous AI remediation. See [CLAIMS_EVIDENCE.md](CLAIMS_EVIDENCE.md).
- Phase B3 November 20: live active-trunk disable 13.042 s convergence, partition restoration 8.526 s, unsafe redundant restore rejected, and meter drop counters observed under broadcast load. This was an executor-verification harness, not an LLM experiment; see [PHASE_B3_LIVE_RESULTS_20261120.md](PHASE_B3_LIVE_RESULTS_20261120.md).
- Median live OVS executor latency 86.863 ms across five historical transactions, not a production guarantee.

Do not report December 9 as a live pass or describe the topology verifier as a mathematical proof of the whole network.
