# Security controls: visual walkthroughs

Twelve short, illustrative sequences connect the toolkit's main security boundaries. They explain how components fit together; they are not recordings of running services, new test results, a turnkey deployment or certification. The [capability catalog](../CAPABILITIES.md) remains the full inventory, including features without a dedicated animation.

Read a scene, identify its trusted owner and missing prerequisites, then open the implementation contract. Gold marks the current focus, green an accepted condition, red a refusal, and neutral labels a pending or unverified boundary. Words and symbols accompany color. The text beneath each heading explains the essential point without requiring animation playback.

| Boundary | Walkthrough |
| --- | --- |
| Identity | [Login and exact-operation authorization](#1-login-and-exact-operation-authorization) |
| Uploaded content | [Quarantine, scan and promotion](#2-quarantine-scan-and-promotion) |
| Publisher and release files | [Registry authenticity and file integrity](#3-registry-authenticity-and-file-integrity) |
| Network and administration | [Origin admission, HTTP policy and SSH](#4-origin-admission-http-policy-and-ssh) |
| Application data | [Tenant isolation and field encryption](#5-tenant-isolation-and-field-encryption) |
| Distributed requests | [Shared replay state and business retries](#6-shared-replay-state-and-business-retries) |
| AI agents | [Policy outside the model workspace](#7-policy-outside-the-model-workspace) |
| Runtime isolation | [Container privilege and host boundaries](#8-container-privilege-and-host-boundaries) |
| Dependencies | [Acquisition, inspection and promotion](#9-acquisition-inspection-and-promotion) |
| Recovery and secrets | [Protected input and verified backups](#10-protected-input-and-verified-backups) |
| Production | [Staged deployment and recovery](#11-staged-deployment-and-recovery) |
| Operations | [Audit segments, SIEM and human review](#12-audit-segments-siem-and-human-review) |

## 1. Login and exact-operation authorization

A server-owned login sequence establishes a session. It does not authorize every sensitive operation. A separate fresh factor check creates a short-lived grant bound to the user, session, action, argument digest and operation ID. Changed arguments are refused. The password verdict stays private before the CAPTCHA boundary.

![Illustrative login stages and exact-operation grant with a modified-request refusal](../assets/login-and-step-up.gif)

**Use:** [authorization contracts](../reference/README.md), [learning path](LEARNING-PATH.md). The core and fixtures are executable references. Real CAPTCHA verification, factor enrollment/recovery, transport, session handling and service-wide admission remain integration work. Federation and account recovery have their own contracts; signing in is separate from authorizing a resource.

## 2. Quarantine, scan and promotion

Intake writes an unavailable object. A scanner examines stable bytes, and a trusted promoter validates policy and copied-byte identity before publication. The scanner cannot publish, media cannot read quarantine, and a clean scan does not authorize a download. Failure or incomplete evidence withholds publication.

![Illustrative isolated upload roles, accepted publication and refused unsafe or uncertain promotion](../assets/upload-isolation.gif)

**Use:** [upload isolation](UPLOAD-ISOLATION.md), [reference pipeline](../reference/upload-pipeline.mjs). The local pipeline and protocol fixtures are distinct from deploying the role-separated Compose candidate. Configure actual scanner custody, updates, limits, promotion, authorization and safe downstream handling.

## 3. Registry authenticity and file integrity

Authenticate the maintainer's signature on the exact `SHA256SUMS` bytes through a trusted verification channel. Then check exact inventory membership and every file's digest. A changed file fails. A checksum match alone does not authenticate its publisher or establish that the software has no vulnerabilities.

![Illustrative trusted-registry verification, complete inventory and changed-file rejection](../assets/release-verification.gif)

**Use:** [release verification](RELEASE-VERIFICATION.md), [offline provenance](OFFLINE-VERIFICATION.md), [supply-chain tools](../enterprise/supply/README.md). The local checksum checker does not perform maintainer signature authentication. CI, hosted attestations and owner signing retain their own observed evidence and trust roots.

## 4. Origin admission, HTTP policy and SSH

Use the expected HTTPS domain and a reviewed origin path. Firewall admission controls which peers can connect; Nginx separately checks hosts, routes, private paths, headers and budgets. A firewall refusal is not an HTTP `403`. Protected-file refusals and exhausted-budget `429` responses are different decisions. The template separates website traffic from its shared API/MCP rate zone.

![Illustrative edge-to-origin route, protected paths, two traffic budget classes and unverified origin prerequisites](../assets/origin-boundary.gif)

**Use:** [Cloudflare and origin](CLOUDFLARE-EDGE.md), [infrastructure](INFRASTRUCTURE.md), [Nginx candidate](../infra/nginx/nginx.conf.template). Configure and verify proxy ranges, both IP families, trusted real-IP restoration, TLS and effective rules. A forwarded header cannot grant allowlist membership. SSH remains a firewall/sshd/key-authentication boundary, not an Nginx HTTP feature. These are candidates and operating guidance, not an activated CDN or DDoS service.

## 5. Tenant isolation and field encryption

Validate the input schema and bind values as query parameters. A trusted application-to-database principal enforces tenant RLS and column permissions. The storage table in the animation is a conceptual storage view: the shipped ordinary tenant role cannot select private ciphertext, including for its own rows. A separate authorized field service applies row/field policy before KMS unwrap and authenticated decryption.

![Illustrative tenant storage, metadata-only tenant access, separate authorized field service and missing-KMS hold](../assets/database-field-security.gif)

**Use:** [database security](DATABASE-SECURITY.md), [PostgreSQL contracts](../infra/database/README.md), [field envelopes](../reference/field-encryption.README.md), [cloud KMS ports](../enterprise/cloud-kms/README.md). These are separate integration contracts, not a single prewired service. Supply verified tenant identity, role/pool setup, workload identity, key policy and retained key versions. Keep plaintext and DEKs out of logs. Native engine patching remains a separate requirement.

## 6. Shared replay state and business retries

Every instance must share authoritative nonce state with atomic uniqueness and consistent expiry/clock enforcement. A repeated request nonce is denied. A permitted fresh-nonce retry may use a separate result ledger for the same authorized logical operation. A quota reservation does not itself record or prove a business effect.

![Illustrative shared nonce ledger, duplicate denial, separate local result ledger and held failover recovery](../assets/shared-replay.gif)

**Use:** [database replay contracts](../infra/database/README.md), [distributed admission](../enterprise/distributed/README.md), [local operation result contract](../reference/README.md). The local SQL effect/result transaction is different from a distributed external effect. Validate actual fencing, state preservation, clocks, failover and unknown-outcome reconciliation before reopening admission after recovery.

## 7. Policy outside the model workspace

Documents and tool results are data. A model proposes a fixed tool request; a trusted host checks identity, arguments, scope, exact approval, budgets and current generation before dispatch. Changed or revoked approval is refused. Missing trusted adapters or a handler holds setup. Returned material does not become new policy.

![Illustrative separation of untrusted material, model proposal, outside policy controller and constrained executor](../assets/agent-authority.gif)

**Use:** [agent runtime](AI-AGENT-RUNTIME.md), [guard contract](../enterprise/agent-runtime/README.md), [memory/cache](../enterprise/ai-memory/README.md), [action boundaries](../enterprise/ai-boundaries/README.md). The local guard is not an OS sandbox, an enforced network gateway or a distributed replay service. Its host process, real containment, egress, secret consumer and external stop mechanisms need verified deployment boundaries.

## 8. Container privilege and host boundaries

Run the required application as non-root using a reviewed image. Keep code read-only, allow bounded temporary writes, drop unnecessary capabilities, forbid privilege escalation and set resource limits. Narrow mounts and no host socket avoid granting broad host access. The container still executes its application, has its own accessible memory and shares the host kernel.

![Illustrative nested host/container boundary, bounded writes, denied broad host access and unqualified-profile hold](../assets/container-boundary.gif)

**Use:** [infrastructure](INFRASTRUCTURE.md), [container candidate](../infra/container/compose.yaml), [security model](SECURITY-MODEL.md). Qualify the image digest, Linux networking, effective runtime restrictions and proxy-to-service connectivity. Compose settings do not independently enforce an application domain allowlist. Stronger threats may require a separately verified sandbox or VM.

## 9. Acquisition, inspection and promotion

New dependencies enter quarantine. A bounded offline inventory inspects supported archive members without importing a package or running install hooks. Origin verification, fixed checks and human/AI-assisted review support a trusted approval of exact bytes. Only approved pinned artifacts move into the controlled build/runtime path. Changed bytes, unsafe members and missing provenance stay unapproved.

![Illustrative networked acquisition, offline archive review, exact-byte approval and controlled dependency consumption](../assets/dependency-quarantine.gif)

**Use:** [operations](OPERATIONS.md), [quarantine contract](INFRASTRUCTURE.md), [fixed archive inspector](../infra/container/quarantine.py). Inventory success is not a malware-clearance or vulnerability-free certificate. Reviewed analyzer images, acquisition filtering, promotion and actual controlled registries remain separate integration responsibilities.

## 10. Protected input and verified backups

Use explicit inputs and consistent native database dumps where required. Record paths and hashes, encrypt the archive, maintain separate recovery custody and verify an isolated restoration against the agreed snapshot. Missing credentials, failed authentication or mismatched files leave recovery unverified. Restoration uses a new target, not an automatic overwrite of production data.

![Illustrative backup lifecycle, human-only hidden input, separate consumer, verified restore and unavailable recovery prerequisites](../assets/verified-backup.gif)

**Use:** [verified backup skill](../skills/verified-backup/SKILL.md), [protected input skill](../skills/protected-terminal-input/SKILL.md), [operations](OPERATIONS.md). The protected-input example requires the human's supported interactive Linux terminal. Never send values through AI/chat, command arguments or logs. A stored input record is not operation authority; actual consumers and independent step-up remain separate. Same-user full-access isolation needs a stronger OS/external boundary.

## 11. Staged deployment and recovery

Prepare an explicit production payload and review its integrity, secrets, configuration, versions and target. Establish consistent backups and schema-compatible recovery. Verify the actual replacement instance and real request paths before promoting it. A failed candidate stays unaccepted; rollback must account for database migrations and intervening writes.

![Illustrative deployment timeline, accepted-service preservation, candidate checks, conditional promotion and held or failed rollout](../assets/secure-deployment.gif)

**Use:** [deployment procedure](DEPLOYMENT.md), [production preparation](PRODUCTION.md), [runtime rollout contract](../enterprise/runtime/README.md). The kit supplies a staging helper and operating procedures. Neither the animation nor a running process establishes successful production activation. Exact target authority, real readiness/function checks and recovery actions remain with the operator.

## 12. Audit segments, SIEM and human review

Validate scoped audit records against schema, expected source/range, chain continuity, independently held checkpoints and the expected batch identity. Emit the permitted NDJSON projection and receipt. A gap or wrong checkpoint withholds acceptance. An alert calls for contextual human review, not a declaration of compromise or authority for an external response.

![Illustrative checkpoint-bound audit export, human triage, continuity refusal and missing-collector delivery uncertainty](../assets/audit-evidence.gif)

**Use:** [audit evidence](../enterprise/evidence/README.md) and [SIEM contracts and operational playbooks](../enterprise/operations/README.md). The export is offline. A local receipt does not establish authenticated collector delivery, durable acknowledgement, active monitoring or a completed incident response. Real event collection, retention, alerting and response drills require their own verified integrations.

## Use the scenes with an AI agent

Choose one boundary and ask the agent to locate the cited implementation, explain one permitted case, one refused case and one unavailable prerequisite. Use synthetic data, inspect actual results and record what remains unverified in your environment. Continue through the [learning path](LEARNING-PATH.md) and [full laboratory](ALL-LAB.md). A diagram supplies understanding, not execution authority or evidence that the local laboratory ran.
