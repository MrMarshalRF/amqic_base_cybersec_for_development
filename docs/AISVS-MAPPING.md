# AISVS 1.01 mapping

## TL;DR

This kit indexes all **213 active chapter requirements** and **69 Appendix C requirements** from OWASP AISVS 1.01. The machine-readable [crosswalk](../verification/aisvs-v1.01.json) records each versioned ID, upstream verification level, concise label, immutable source URL, applicability profiles, local evidence relationships and remaining gaps. The removed placeholder `v1.01-C10.2.6` is recorded separately and excluded from the 282 active rows.

The index is complete for this pinned release. Control implementation, deployment assurance and certification are not established by index completeness. A local reference or passing synthetic test can support only the behavior and boundary it exercises.

## Where it helps

Use the crosswalk when designing an AI integration, reviewing a tool adapter, selecting tests or collecting deployment evidence. It connects the kit's [AI runtime guide](AI-AGENT-RUNTIME.md), [LLM resilience guide](LLM-JAILBREAK-RESILIENCE.md) and reference modules to specific, versioned verification objectives. It keeps training, model artifacts, inference safety, adversarial evaluation and AI-assisted development visible when the kit has no implementing component.

AISVS covers technical verification objectives. Select risk, jurisdiction and governance obligations separately. Generic web authorization, a prompt rule, a package checksum or a document reference cannot establish every AI-specific requirement.

## Source and license

The source is [OWASP AISVS tag v1.01](https://github.com/OWASP/AISVS/tree/v1.01), pinned to commit [3ae3af45c363467b8ad823ef79219236e67ca22f](https://github.com/OWASP/AISVS/tree/3ae3af45c363467b8ad823ef79219236e67ca22f/1.01/en). The JSON contains immutable per-requirement links and source-file SHA-256 hashes. A newer development branch does not change this mapping automatically.

**Copyright (c) 2025-2026 The AISVS Project.** AISVS is licensed under [Creative Commons Attribution-ShareAlike 4.0 International](https://creativecommons.org/licenses/by-sa/4.0/); see the [pinned upstream license](https://github.com/OWASP/AISVS/blob/3ae3af45c363467b8ad823ef79219236e67ca22f/LICENSE.md).

This document and `verification/aisvs-v1.01.json` are modified adaptations distributed under **CC-BY-SA-4.0**. AMQIC added concise labels, reorganized the index into applicability profiles, and supplied local statuses, evidence relationships and gaps. The upstream requirement text and its normative meaning remain authoritative; these labels are navigation aids. Preserve source attribution, the license and this modification notice when sharing or adapting these files.

Original AMQIC implementation code remains separately MIT-licensed. This crosswalk does not relicense upstream AISVS content as MIT. No OWASP logo, endorsement, certification or complete conformance is claimed.

## Select scope from the real system

Start from a component and data-flow inventory. Select every profile that matches the deployed application or development workflow; several profiles usually apply together.

| Profile | Select when | Main areas |
| --- | --- | --- |
| AI inference | Inputs reach a hosted or local model, or model outputs reach users or application logic. | C2, C3, C5, C7, C11, C12 |
| Model training | Training, fine-tuning, annotation or reinforcement-learning stages are operated. | C1, C3, C6, C11, C12 |
| Model artifacts | Weights, tokenizers, adapters or safety models are imported, packaged, loaded or distributed. | C3, C4, C6 |
| Local or edge inference | Models run on controlled compute, accelerators, mobile or edge devices. | C4, C5 |
| RAG and memory | The system embeds, retrieves, caches or persists knowledge for model or agent use. | C5, C7, C8, C12 |
| Agents and tools | Model proposals can lead to tools, delegated work or autonomous actions. | C5, C9, C12 |
| MCP | A client, server or intermediary uses MCP capabilities. | C10 |
| AI-assisted development | AI creates or reviews source, infrastructure or delivery changes. | Appendix C |
| AI monitoring | The operator observes AI requests, actions, knowledge sources or model changes. | C12 |

Profiles help find applicable requirements; they do not waive the others. Review individual clauses, including modality, hardware, provider and workflow conditions. Choose the target verification level from the system's actual risk. The source levels 1, 2 and 3 in the index are requirement metadata, not scores awarded to this kit.

An operator may record a requirement as not applicable only with reviewed evidence of the absent component or activity: the inventory revision, rationale, accountable owner and review reference. A hosted model does not automatically remove inference, data, access-control, output or monitoring obligations. Using AI to develop software can make Appendix C applicable even when the shipped application contains no AI model. Missing implementation or missing evidence stays open.

## Read statuses and evidence precisely

| Status | Meaning |
| --- | --- |
| `partial-reference` | A bounded local reference demonstrates part of the objective. Read its evidence scope and every gap; target integration is still required. |
| `manual-integration` | Relevant guidance or an integration task exists. The operator must implement and verify enforcement in the intended system. |
| `unassessed` | No requirement-level assessment has established implementation or applicability. Empty evidence and check arrays are intentional. |
| `not-applicable` | A consumer has separately recorded reviewed evidence that the relevant component or activity is absent. The distributed baseline uses no blanket exemptions. |

Each row identifies evidence paths and relevant check IDs where a relationship exists. A check ID points to a local check; it does not say that every normative clause was met or that an external service was tested. `node-tests` covers bounded synthetic reference behavior. `coverage-membership` and `sha256-registry` check inventory and integrity; they do not prove a document's recommended control is deployed. See [validation boundaries](VALIDATION-MATRIX.md) and [verification](VERIFICATION.md).

The current index uses no satisfied, certified or fully met status. Independent qualified **human** review remains explicit for AC.4.1. AI review or a local policy helper does not supply the source-control, CI and registry enforcement required by AC.8.1 or the distinct principals required by AC.8.4.

## Complete inventory

The JSON is the exhaustive row-level inventory. Appendix A supplies vocabulary and Appendix B supplies a control-family inventory; they are not extra independent requirements added to the active total. Appendix C is retained as its own 69-row group.

| Source group | Area | Active rows |
| --- | --- | ---: |
| C1 | Training data integrity and traceability | 13 |
| C2 | Input validation | 12 |
| C3 | Model lifecycle and change control | 15 |
| C4 | Infrastructure and deployment | 14 |
| C5 | AI access control and identity | 11 |
| C6 | Model supply chain | 7 |
| C7 | Model behavior and output controls | 14 |
| C8 | Memory, embeddings and vector databases | 11 |
| C9 | Agents and orchestration | 37 |
| C10 | MCP | 39 |
| C11 | Adversarial robustness | 19 |
| C12 | Monitoring and logging | 21 |
| Appendix C | AI-assisted secure coding | 69 |

## Collect evidence before deployment claims

1. Freeze the source commit, system inventory, selected level, profiles and individual applicability decisions.
2. Map each applicable clause to the component that actually enforces it. Distinguish the model adapter, trusted host, MCP transport, identity provider, data store, operating system and human channel.
3. Run the relevant local positive, negative and unknown-result cases against the accepted source. Preserve fixture versions and check results. Verify the actual integration separately, using authorized tests appropriate to that environment.
4. Record gaps and external dependencies. A mock, same-process guard, offline planner or unconfigured template cannot establish production isolation, authentication or response quality.
5. Bind any assessment statement to exact source bytes, configuration, test scope, review and deployment revision. Reassess affected controls when those inputs change.

For memory, verify tenant and caller scope during retrieval and assembly, source validation before trusted writes, expiry and quarantine exclusion, metadata integrity and reset behavior. A synthetic document store does not implement embedding generation, semantic poisoning detection or a production vector database.

For MCP, verify authentication, audience/scope checks, discovery and call authorization, response validation, protocol/transport controls, capability changes, endpoint consent, private caching and elicitation in the real client/server pair. A pinned catalog or consent receipt does not provide OAuth, transport security, argument authorization or a remote sandbox.

For action chains, classify effects in a trusted component, bind approval to the complete cumulative chain, reject changed parameters and consume approved executions once. The final consumer must enforce the receipt; a plan or receipt object alone cannot constrain arbitrary tool access. Preserve separate approval-key custody and an effective operator stop.

For monitoring, distinguish proposals, denials, approvals, dispatches, confirmed effects and unresolved results. Keep secrets and unnecessary personal data out of general logs. Where the source requires content or action evidence, use access-controlled, redacted, retained evidence with opaque references in general telemetry. Missing content evidence remains a documented gap; a digest alone does not establish every audit clause.

For AI-assisted development, verify human review, repository protections, fork handling, least-privilege CI, provenance, secret exposure response and the ability to revoke compromised agent identities. Review and incident procedures need operational evidence; prose alone does not enforce separation of duties or rotate exposed credentials.
