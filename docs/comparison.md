# Comparison and scope

AgentIR preserves supplied agent-related artifacts, verifies evidence integrity, reconstructs timelines and runs explainable forensic detections. It does not capture comprehensive host telemetry or replace an enterprise DFIR platform.

| Tool / layer | Primary focus | Relationship |
|---|---|---|
| [Velociraptor](https://docs.velociraptor.app/) | Endpoint visibility, collection and response at scale | Complementary. AgentIR focuses on AI-agent session/configuration artifacts and a local case workflow, not fleet management. |
| [Plaso](https://plaso.readthedocs.io/) | Extraction and super-timeline creation from many host artifact types | Complementary. AgentIR has agent-specific parsers and detections but much narrower host-artifact coverage. |
| SIEM platforms | Central search, correlation and incident handling | A possible destination through explicit opt-in shipping; shipping does not imply validation against a particular production SIEM. |
| Sigma/YARA ecosystems | Portable detection/content formats | AgentIR implements deliberately limited Sigma-lite/YARA-lite subsets, not full engine compatibility. |

Use the [README](../README.md) and threat model for exact supported parsers, integrity guarantees and limitations. Adjacent tools evolve; check their current documentation rather than treating this table as a feature matrix.
