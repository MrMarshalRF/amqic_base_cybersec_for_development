# Learn the toolkit with your AI agent

This learning path is for developers who are new to cybersecurity and want to understand, test and adopt the measures in this repository. It also gives an AI assistant a structured teaching route. Work through one lesson at a time and keep the evidence from your own environment.

The kit is a collection of reusable components and operating guides, not a standalone application to install. You do not need to adopt everything. Start with the mechanisms relevant to your application, then use the full [capability catalog](../CAPABILITIES.md) to identify gaps. A lesson completed with synthetic fixtures does not establish that your production system has that protection.

## 1. Choose a starting point

| Your situation | Start here | First deliverable |
| --- | --- | --- |
| You have never worked with security controls | Sections 2–5, then lessons A and B | Explain identity, authorization, secrets and trust boundaries in your own words. |
| You have a website with accounts or forms | Lessons B–F, then H and L | A small integration plan for login, input/output, database and uploads. |
| You maintain an API or MCP service | Lessons B, D, G, I and L | A map of identities, permitted actions, replay state and trusted tool boundaries. |
| You operate servers or containers | Lessons G, H, J and L | An inventory of listeners, privilege, network paths and recovery access. |
| You integrate AI agents or extensions | Lessons A, I, J and K | An outside-the-agent policy, approval and credential flow with explicit limits. |
| You review a release or supply chain | Lessons A, C and L | Exact file inventory, provenance checks and an evidence summary. |

Read [security basics](SECURITY-BASICS.md) whenever a term is unfamiliar. Use the linked module guide before copying code: the overview is not its API contract. Read [AGENTS.md](../AGENTS.md) with your assistant before changing the repository.

## 2. Learn four distinctions first

- **Authentication versus authorization:** identifying Alice does not mean Alice may delete Bob's record. Check the permitted action, row and field on every request.
- **Data versus authority:** a form field, uploaded file, document or tool response can contain instructions. Its content does not grant permission to execute them.
- **A hash versus a trusted signature:** matching SHA-256 identifies bytes. Authenticating the signed registry identifies the publisher under that signing process. Scans and hashes alone do not establish safe code.
- **A local example versus a deployed control:** a test can prove its assertion for its inputs. A template still needs review and application; a guide needs an operator, evidence sources and enforcement.

For each mechanism ask: what threat does it address, which component enforces it, which input must already be trusted, and what remains outside its scope? If your assistant cannot point to the relevant source and test or operational check, record the answer as unverified.

Keep this small glossary nearby:

| Term | Plain-language meaning |
| --- | --- |
| Principal / tenant | The authenticated identity / customer boundary whose permissions the server enforces. |
| Session | A temporary authenticated relationship that still needs current authorization, expiry and revocation. |
| Nonce / replay | A one-use request identifier / an attempt to reuse previously accepted material. |
| Idempotency | The same authorized logical operation returns its saved result instead of repeating the effect. |
| Trusted adapter | Application-supplied code that establishes a fact or calls an approved service; its name alone does not make it trustworthy. |
| Quarantine | Separate custody for untrusted files or packages before deciding what may be used. |
| Fail closed | Missing or invalid required evidence denies that operation, while the service reports the actual unavailable condition. |
| Threat model | A statement of what you protect, from whom, through which boundaries and under which assumptions. |

## 3. Agree on a safe learning workspace

Use a copy or branch dedicated to learning, synthetic users and records, and a new report directory outside the repository. Preserve the release you downloaded. Before executing its scripts, authenticate its registry through the documented [release-verification process](RELEASE-VERIFICATION.md) and compare the file hashes. Keep package/runtime acquisition subject to your normal reviewed-source process.

The synthetic laboratory does not require your personal vault, live cloud credentials, production database or paid AI API. Never paste keys, passwords, recovery codes, customer data or raw secret-scan output into an assistant conversation. When a real integration eventually needs credentials, use the human-operated protected-input procedure for that exact operation.

Agree with your assistant which actions it may take. Reading files and planning a lab are different from starting containers, downloading prerequisites, changing firewall rules or deploying. A lesson prompt does not grant access to other systems. Keep external/manual exercises pending until the actual target, permissions and recovery path are known.

Save a short private learning journal. Include repository commit/version, lesson, ordinary/refused/unknown cases, actual command or manual check, result, source hashes and remaining work. Do not copy secret values, raw customer traffic or internal identifiers into a public learning report.

## 4. Use this teaching prompt

Copy this into your own agent session and replace the placeholders with nonsecret scope:

```text
Teach me one lesson from docs/LEARNING-PATH.md in this checked repository.
My application type: <website / API / MCP / service / learning only>.
My current lesson: <letter and title>. My experience: <brief description>.
Allowed actions now: read local source and propose synthetic exercises only.

Read AGENTS.md and the relevant module guide. Explain the threat and mechanism
in plain English, then show the actual source entry points and their contracts.
Identify trusted inputs, the enforcing component and deployment gaps.
Propose one permitted case, one refused case and one unknown/unavailable case.
Describe the exact effects and prerequisites before asking to run an exercise.
Use synthetic data, existing fixed commands and a new external report path.
Report what actually ran, passed, failed, was skipped or remains unverified.
Do not request secrets in chat, change production, install an external tool,
weaken controls or claim a guide is an implemented detector.
Ask me to explain the result in my own words before moving to the next lesson.
```

When you authorize an exercise, name the exact command, source revision and disposable resources it needs. Keep that decision separate from permission to deploy. Ask the assistant to show the ordinary working case as well as the refusal; a system that rejects everything is not a successful integration.

## 5. First practical session

From the repository root, inspect installed versions:

```sh
node --version
python --version
```

Compare them with [requirements](../README.md#requirements) and [version guidance](VERSIONS.md). A missing runtime is a prerequisite to resolve, not evidence that the kit passed or failed. Use the Python executable appropriate to your platform, for example `python3` where applicable.

Read the plan without starting services:

```sh
node scripts/verify.mjs --plan
```

Locate a scenario, its checks, prerequisites, effects and limits in the JSON. Ask your assistant why an external identity provider or Cloudflare setting cannot be marked successful by a local plan.

After authorizing the synthetic example, run:

```sh
node --experimental-sqlite reference/demo.mjs
```

The demo uses synthetic adapters and in-memory state. Explain the login stages, a sensitive operation and why `sameResult=true` on its retry means the saved result was returned. It starts no public server. For its exact expected behavior and supported runtime see the [core guide](../reference/README.md#local-execution).

Checkpoint: find where the identity is established, where permission is checked, how the operation is bound, and which adapters are synthetic. If you cannot explain those four points, revisit lesson B before integrating anything.

## 6. The complete learning route

Each lesson follows **explain → locate → predict → authorize practice → observe → teach back → integrate one small piece**. The examples below are exercises to discuss or run in the approved synthetic workspace; they are not reports of tests already performed for you.

### A. Trust, inventory and evidence

Read the [security model](SECURITY-MODEL.md), [capability status definitions](../CAPABILITIES.md#read-capability-status-correctly), [validation guide](VALIDATION.md) and [claim registry](../verification/claims.json).

Choose three items: an executable reference, a configuration candidate and a guide. Find the associated source and check. Compare a `passed` result with `source_reviewed`, `not_run` or `external_not_run`. Preserve the exact spelling and meaning of each report status rather than translating every nonfailure into success.

Practice: explain why a completed scan with unsupported engines is incomplete engine coverage; why a valid file hash does not authenticate its publisher; and why an old successful report cannot cover newly edited bytes. Deliverable: a one-page evidence ledger with what is implemented, tested, configured and still unverified.

### B. Accounts, sessions, machine identities and sensitive operations

Read the [authorization core](../reference/README.md), [external review follow-up](INDEPENDENT-REVIEW.md) and [application boundaries](APPLICATION-BOUNDARIES.md).

Trace identity → password → CAPTCHA → TOTP → session. Explain why a CAPTCHA-stage response does not reveal password correctness, why the server keeps the verdict private, and why a browser cannot skip stages by hiding fields. Review trusted source derivation, cookie/CSRF requirements, enrollment/recovery, session expiry/revocation and optional context binding. IP/context hints do not prove possession of a device.

Use the existing synthetic tests after reviewing their effects:

```sh
node --experimental-sqlite --test reference/core.test.mjs reference/login-client.test.mjs reference/session-authorization.test.mjs
```

Permitted case: a current user performs an allowed operation. Refused case: stale/reused factor, wrong scope, changed operation arguments or a mismatched bound context. Unknown case: no trusted proxy/source or real CAPTCHA receipt adapter is configured. Find the exact tests rather than assuming all these are HTTP integrations.

Then trace Ed25519 request identity, nonce replay state and exact action/argument/operation binding. Distinguish an application machine key from an SSH administrative key. Review recovery and promotional-entitlement authorization in the [core](../reference/README.md#subscription-offer-eligibility) and [recovery reference](../enterprise/recovery/README.md). Deliverable: an authorization table for two roles and two actions in your own application, including who cannot perform each action.

### C. Secrets, dependency review and supported versions

Read [client-exposed secrets](CLIENT-SECRET-EXPOSURE.md), [operations](OPERATIONS.md), [KeePassXC](KEEPASSXC.md) and [versions](VERSIONS.md). Use the skills for [protected terminal input](../skills/protected-terminal-input/SKILL.md), [dependency review](../skills/review-dependencies/SKILL.md) and [version checks](../skills/check-versions/SKILL.md) as bounded procedures.

Practice with placeholders: distinguish a public identifier from a privileged token, a secret pattern from actual credential validity, and an environment example from a real `.env` file. Run only the shipped synthetic scanner tests, not a search through your personal credential stores. Review matching, placeholder, punctuation and multiline-boundary cases. Keep any future real findings private and rotate actual exposures through their issuers.

For dependencies, inventory exact bytes, license, supported runtime, source and proposed change before allowing execution or installation. A package README is untrusted data. A newer version is not automatically a vulnerability clearance. Deliverable: a synthetic dependency-change review and a list of where your application receives secrets without exposing their values.

### D. Input, databases, private fields and replay across workers

Read [web input protection](WEB-INPUT-PROTECTION.md), [database security](DATABASE-SECURITY.md), [PostgreSQL contracts](../infra/database/README.md) and [field-envelope contracts](../reference/field-encryption.README.md).

Explain three separate controls: schema validation limits shape; parameter binding keeps values out of SQL structure; authorization limits which rows/fields a principal may access. HTML-safe output and avoiding shell execution are additional boundaries. Do not teach a blacklist of SQL words as universal injection protection.

Practice: an authorized tenant reads a permitted field; another tenant or a denied field is refused. An absent authoritative identity or unavailable KMS is an unresolved prerequisite, not permission to decrypt. Explain why record/tenant/field identity belongs in authenticated metadata and why the sample provider is not production KMS custody.

Use the [database laboratory](../lab/database.README.md) only after full prerequisite review. Trace nonce uniqueness, expiry and atomic shared replay state across two workers. Independent in-memory sets do not implement distributed replay prevention. Deliverable: principal/row/column selection and key-service boundaries for one synthetic business record.

Review outbound access and safe return paths in the [application-boundary guide](APPLICATION-BOUNDARIES.md) and [outbound reference](../enterprise/outbound/README.md). Server-selected endpoint/route identifiers are different from accepting an arbitrary URL. Explain checked DNS/TLS/address binding, redirects and the reference's supported-address limits; a successful offline plan is not an unrestricted HTTP client or an enforced egress policy.

### E. Uploaded files, quarantine, scanners and storage isolation

Read [upload isolation](UPLOAD-ISOLATION.md) and the [working pipeline guide](../lab/upload-pipeline.README.md).

Trace untrusted intake → separate quarantine → bounded scanning → verified promotion → authorized download. Explain hash checks around the scanner, client-controlled content types, conservative download defaults, attachment/nosniff at HTTP integration and the separation from primary storage. A clean scanner result does not authorize the file or make arbitrary active content safe to execute.

Permitted case: a harmless allowed fixture reaches the download boundary. Refused case: the synthetic marker or a changed file prevents promotion. Unknown case: scanner unavailable or role isolation unverified. Use the laboratory's harmless fixtures, never real malware or an offensive package. Deliverable: a mount/identity/data-flow table for intake, scanner, promoted storage and download.

Then read [service protection](SERVICE-PROTECTION.md) and [bounded admission](../lab/admission.README.md). Compare a shared Redis counter, a PoW challenge and a business authorization decision: none substitutes for the others. An admitted normal request works, a spent/expired challenge or exceeded budget is refused, and unavailable shared state remains a failure to establish admission. A low-cost puzzle is friction, not proof of a human; distributed state, restart and failover need their stated deployment checks.

### F. Backups, encryption and recovery

Read [operations](OPERATIONS.md), [verified backup skill](../skills/verified-backup/SKILL.md) and [deployment rollback](DEPLOYMENT.md).

A backup succeeds only when its intended data can be restored into a separate destination and verified. A live database needs a database-native consistent dump or snapshot. Understand versioned archive formats, supported legacy reading, authenticated metadata and why plaintext is not published before tag verification. Keep passphrases separate from the archive; do not ask an assistant to see them.

Practice on synthetic files: successful restore, wrong passphrase/tampered archive refusal, and missing recovery material. Never overwrite production or remove persistent backups as a lesson. Critical destructive actions need the actual independent confirmation mechanism. Deliverable: a restore checklist with owner, recovery access, consistency method and evidence, without secret values.

### G. Origin, network access, HTTPS, CSP and edge controls

Read [infrastructure](INFRASTRUCTURE.md), [Nginx edge protection](NGINX-EDGE-SECURITY.md), [initial deployment](INITIAL-DEPLOYMENT.md), [VPN tunnels](VPN-TUNNELS.md) and [Cloudflare](CLOUDFLARE-EDGE.md).

Locate which component enforces each rule: sshd checks administrative keys, a firewall controls network reachability, Nginx controls HTTP routes and trusted proxy restoration, and the application authorizes actions. HTTP routing does not make an SSH port key-only. CSP limits supported browser content behavior; it does not replace output handling or authorization.

Practice through isolated fixtures: a legitimate page/API works, a protected path is denied, excess traffic gets the expected rate response, and an untrusted forwarded header grants nothing. Tune example rates against legitimate workloads and shared-IP traffic. Inspect HTTP→HTTPS, direct-IP/default-host handling and normal/error headers in the actual rendered candidate.

External DNS/proxy/origin access and Cloudflare cache/DDoS policy require provider verification. A local cache test cannot establish your account's configuration. Deliverable: public and administrative request-path maps with permitted/denied routes and recovery access.

### H. Hosts, containers, Java and analysis-tool containment

Read [runtime integrity](AGENT-RUNTIME-INTEGRITY.md), [SSH key integrity](SSH-KEY-INTEGRITY.md), [binary transformations](BINARY-OBFUSCATION.md), [analyst tooling](ANALYST-TOOLING-SECURITY.md) and [enterprise runtime contracts](../enterprise/runtime/README.md).

Trace least-privilege identity, read-only mounts, capability drops, syscall/process limits, absent shells/sockets and constrained network access. These reduce exposure; a configuration file does not prove the running container uses it. Inventory and patch Java/application runtimes and database engines separately from application policy. Do not assume a language's name, container label or an unverified CVE claim proves remediation.

Practice using the fixed lab: a required workload operation succeeds while forbidden privileges or unavailable tools remain blocked. Keep symbol separation distinct from secret protection. Use benign sample inputs in an analyst sandbox; never install a suspicious plugin/toolkit on the corporate host to identify it. Deliverable: effective-runtime evidence with source/build identity, allowed operations and measured containment gaps.

### I. AI agents, MCP, consent, memory and action chains

Read [agent runtime](AI-AGENT-RUNTIME.md), [static configuration review](AGENT-CONFIG-REVIEW.md), [LLM resilience](LLM-JAILBREAK-RESILIENCE.md), [memory/cache](../enterprise/ai-memory/README.md) and [action boundaries](../enterprise/ai-boundaries/README.md).

Explain the workshop model: the agent proposes an action; a trusted outside host owns identity, permissions, approval, credential mediation, admission and emergency stop. Tool descriptions, retrieved text and model output cannot approve themselves. Catalog or destination changes require renewed checks; prior consent is not blanket authority for a chain of actions.

Practice with inert fixtures: admitted information remains useful; an instruction embedded in a document cannot widen authority; stale consent, another tenant's memory or a wrong authorization-context cache key is refused. Missing host enforcement remains unknown even if a local object says `approved`. Avoid real secrets and harmful payloads.

Separate read-only inventory from remote commands, client generation, file transfer and relay/listener creation. Review nested services before launch. Deliverable: a proposed tool catalog with exact actions/targets, external approval binding, retention and a revocation path that the agent cannot edit.

### J. Monitoring, incident response and legitimate near matches

Read [behavior review](AGENTIC-ATTACK-DETECTION.md), [C2 review](COMMAND-AND-CONTROL-MONITORING.md), [host egress](HOST-EGRESS-MONITORING.md), [identity monitoring](IDENTITY-MONITORING.md), [directory review](DIRECTORY-IDENTITY-MONITORING.md) and [private indicators](INDICATOR-HANDLING.md).

An unexpected child process, socket or repeated connection is a lead, not proof of compromise. Correlate independent event sources with stable process identity, asset/tenant linkage, clock uncertainty and the workload's approved scope. A renamed binary keeps its content hash; a packed binary can alter bytes and visibility. Names, signatures and hashes alone do not establish intent or authorization.

Practice as a tabletop: compare an unexpected bundled service/relay with an approved development helper and with missing process/socket evidence. The latter remains unverified. Keep exact indicators and raw commands in private custody; export only the supported sanitized SIEM fields. Do not create new enum values to fit an example. Use the [operations/SIEM guide](../enterprise/operations/README.md) for schema boundaries.

Deliverable: a private evidence timeline, permitted near match, missing-evidence list and separately authorized containment/recovery plan. The guides do not install collectors or establish detection effectiveness. Treat public exposure/campaign material as context in [external reconnaissance](EXTERNAL-RECON-DEGRADATION.md) and [probing/disclosure](AUTOMATED-PROBING-DEFENSE.md); never probe third-party targets as an exercise.

### K. Enterprise adapters and standards without overclaiming

Read the [enterprise guide](../enterprise/README.md), [distributed admission](../enterprise/distributed/README.md), [cloud KMS](../enterprise/cloud-kms/README.md), [federation](../enterprise/federation/README.md), [rotation](../enterprise/rotation/README.md) and [AISVS mapping](AISVS-MAPPING.md).

Trace shared quotas, failover/time assumptions, workload identity, field authorization before key unwrap, role mapping, revocation, key rotation and audit/retention ownership. Explain the difference between a local fixture, a provider adapter and a verified real cloud/IdP deployment. Disabled or unconfigured providers are unavailable, not passed. Begin with synthetic adapters; do not create accounts or grant live roles just to complete a lesson.

Pick one standards requirement, find its versioned mapping and remaining gap, then identify the actual test or manual acceptance evidence. A control mapping does not confer compliance, certification or a verification level. Preserve the AISVS-derived files' licensing and attribution; original kit code has its own MIT grant. Deliverable: one scoped applicability/evidence/gap row suitable for your application review.

Follow the [policy](../enterprise/policy/README.md), [evidence](../enterprise/evidence/README.md) and [supply](../enterprise/supply/README.md) contracts for the remaining enterprise route. Study policy-gate ordinary/refused cases and property-test limits, source-bound evidence and checkpoints, dependency/SBOM inputs and operating-period ownership. A JSON schema or signed evidence record is not a complete SIEM pipeline or compliance assessment. Monitoring, retention, response and real key rotation require operational runbooks and verification; use the enterprise guide's links rather than inventing an integration from a mock response.

### L. Clean staging, release verification and controlled deployment

Read [production preparation](PRODUCTION.md), [GitHub releases](GITHUB-RELEASES.md), [release verification](RELEASE-VERIFICATION.md), [offline provenance](OFFLINE-VERIFICATION.md) and [deployment](DEPLOYMENT.md).

Practice on a synthetic payload: source allowlist, exclusion of private files, version/license/README/SECURITY inventory, exact final bytes and registry. A matching hash is separate from authenticating its signature. Conventional GitHub/Sigstore attestation is separate from the maintainer's post-quantum signature. Wrong bytes and a wrong trusted signing identity must fail verification; do not execute downloaded code to establish its authenticity.

Follow the release sequence without publishing: finish accepted code/docs and tests, stage a reviewed payload, inspect exact membership, generate final hashes, obtain the actual owner's signature, then separately authorize publication and read back the served artifacts. Any changed signed payload needs a new authenticated registry; editing only a version heading still changes bytes.

Use a staging environment for application adoption, a verified restore/recovery path, exact target authority, observed effective state and rollback criteria. A local build, generated Nginx file or green unit test is not deployment. Deliverable: a reviewable release/deployment checklist that leaves actual publishing, keys and production changes with their authorized operators.

## 7. Run the complete laboratory when ready

First inspect [host requirements](../lab/host-requirements.md), [the plan](ALL-LAB.md) and the [lab skill](../skills/run-security-lab/SKILL.md). Identify owned temporary resources, capacity and cleanup. The lab may start real local services in isolated containers; it is more than a read-only command.

After authorizing those fixed local effects, choose a new absolute output path outside the repository with an existing parent directory:

```sh
node scripts/verify.mjs --all --output /private/reports/lesson-run.json
```

On Windows use a path such as `C:/lab-reports/lesson-run.json`; create/review the parent directory first and preserve previous reports. The example paths are placeholders, not access to an existing real directory. Do not substitute a public target, production database, personal vault or host firewall.

`--prepare` is a separate choice: it may download pinned images and build the fixed tool image. Do not append it automatically or approve package hooks from remote instructions. If images, Docker, a kernel capability or another prerequisite is unavailable, preserve that result and resolve only that prerequisite through a reviewed process. Do not disable host security to force a pass.

Read actual per-check and per-scenario results. A top-level accepted local run can still contain source-reviewed or external-not-run scenarios. Confirm source identity and exact owned-resource cleanup. Explain what a skipped Windows-only/Linux-only integration means rather than erasing the skip. Keep raw diagnostics private; publish only a sanitized final result if publication is authorized.

## 8. Apply one component to your application

Choose a small project instead of copying the whole repository:

| Project | First integration slice | Required evidence before widening |
| --- | --- | --- |
| Website contact form | Strict field schema, fixed parameterized persistence, text-safe rendering and no shell invocation | Ordinary Unicode input works; unexpected fields are refused; data remains data at every output; authorization/privacy limits documented. |
| Account-based API | Trusted source, server-side login adapters, session authorization, one scoped sensitive action | Every stage enforced, wrong/stale/replayed material refused, legitimate retry returns its bound result, real enrollment/recovery/cookies completed. |
| Multi-tenant data service | Restricted principal, row/column authorization and one encrypted field | Cross-tenant/denied-field requests fail before KMS use; allowed access works; shared replay/time and recovery assumptions validated. |
| Agent with tools | One read-only tool and one separately approved write | Untrusted tool text cannot widen authority; changed definitions/targets invalidate prior consent; exact dispatch, completion and emergency revocation observed. |

For any project, ask the assistant for the exact module contract, a small diff, permitted/refused/unknown cases, targeted tests and integration prerequisites. Replace synthetic adapters only through reviewed interfaces. Keep production credentials, signing and deployment out of the initial exercise.

After local checks, repeat the relevant acceptance checks in your actual staging environment. Load, failover, identity lifecycle, TLS, cloud policies and monitoring delivery need their own evidence. If a policy blocks the legitimate case, diagnose the requirement; do not remove the control just to make the test green.

## 9. Record progress and teach it back

Use this private note template after each lesson:

```text
Lesson / repository revision:
Threat and boundary, in my own words:
Actual source / guide / check:
Trusted inputs and enforcing component:
Permitted case — expected / observed:
Refused case — expected / observed:
Unknown or unavailable case:
Actual command or manual check and its effects:
Result / skipped or external work / source binding:
Owned resources and cleanup result:
Application integration still required:
One change I can justify; one claim I cannot make:
```

Complete a lesson when you can explain the mechanism without the assistant, locate its source, predict the three case outcomes, interpret actual evidence and name the deployment work that remains. You do not need to memorize every standard identifier or run an external tool to pass this learning checkpoint.

Use [the complete catalog](../CAPABILITIES.md) as your final checklist: account/operation boundaries; input/row/field/outbound access; admission/uploads; origin/network/container controls; secrets/backups/recovery; enterprise adapters; agents/monitoring; production/releases; and verification/AI skills. Follow its claim-by-claim appendix for mechanisms not selected in your first project. Mark unselected areas as not assessed, rather than quietly treating them as covered.

## 10. Common mistakes to catch together

- Treating a plan, template, a guide or a model's explanation as a deployed control.
- Running a test on one revision and applying its result to edited files or a different runtime.
- Copying `X-Forwarded-For`, tenant identity, tool roles or an approval flag from an untrusted request.
- Disabling CAPTCHA, authorization, certificate checks or isolation to simplify learning.
- Assuming rate limits or low-cost PoW identify a person or stop every distributed attack.
- Assuming encrypted archives replace access control, a database snapshot or recovery planning.
- Assuming a signature, familiar program name, antivirus result or standards link proves benign behavior or certification.
- Uploading sensitive review inputs, secrets or raw diagnostics to an assistant, scanner or public issue.
- Granting the AI a general shell or production credentials because a synthetic exercise worked.

When blocked, record the exact missing prerequisite, known cause, evidence limit and next permitted step. Use [SECURITY.md](../SECURITY.md) and the [disclosure policy](DISCLOSURE-POLICY.md) for responsibly reporting a reproducible defect with synthetic evidence. Learning succeeds when you can make and explain a small, verified security decision in your own system.

## 11. Complete claim-to-lesson index

This optional checklist maps all 60 current claim entries to a first study lesson and an existing source entry. The catalog and module guide retain the complete file list, checks and limitations. This table does not create 60 executable exercises: configuration and guidance can require source review or separately authorized deployment checks. Keep your own selected/not-assessed status in the private journal.

| Claim ID | Catalog kind | Start lesson | Source entry |
| --- | --- | --- | --- |
| `staged-authentication` | executable | [Lesson B](#b-accounts-sessions-machine-identities-and-sensitive-operations) | [reference/core.mjs](../reference/core.mjs) |
| `web-input-and-sql` | executable | [Lesson D](#d-input-databases-private-fields-and-replay-across-workers) | [reference/pii-input.mjs](../reference/pii-input.mjs) |
| `machine-signatures` | executable | [Lesson B](#b-accounts-sessions-machine-identities-and-sensitive-operations) | [reference/crypto.mjs](../reference/crypto.mjs) |
| `sensitive-operations` | executable | [Lesson B](#b-accounts-sessions-machine-identities-and-sensitive-operations) | [reference/core.mjs](../reference/core.mjs) |
| `upload-and-clamd` | executable | [Lesson E](#e-uploaded-files-quarantine-scanners-and-storage-isolation) | [reference/upload-pipeline.mjs](../reference/upload-pipeline.mjs) |
| `upload-role-isolation` | configuration | [Lesson E](#e-uploaded-files-quarantine-scanners-and-storage-isolation) | [infra/container/uploads.compose.yaml](../infra/container/uploads.compose.yaml) |
| `pow-replay` | executable | [Lesson E](#e-uploaded-files-quarantine-scanners-and-storage-isolation) | [reference/admission.mjs](../reference/admission.mjs) |
| `redis-limiter` | executable | [Lesson E](#e-uploaded-files-quarantine-scanners-and-storage-isolation) | [reference/admission.mjs](../reference/admission.mjs) |
| `encrypted-backups` | executable | [Lesson F](#f-backups-encryption-and-recovery) | [scripts/archive_crypto.mjs](../scripts/archive_crypto.mjs) |
| `source-preparation` | executable | [Lesson L](#l-clean-staging-release-verification-and-controlled-deployment) | [scripts/prepare_production.py](../scripts/prepare_production.py) |
| `version-checking` | executable | [Lesson C](#c-secrets-dependency-review-and-supported-versions) | [scripts/check_versions.py](../scripts/check_versions.py) |
| `dependency-quarantine` | executable | [Lesson C](#c-secrets-dependency-review-and-supported-versions) | [infra/container/quarantine.py](../infra/container/quarantine.py) |
| `origin-configuration` | configuration | [Lesson G](#g-origin-network-access-https-csp-and-edge-controls) | [infra/nginx/render.py](../infra/nginx/render.py) |
| `container-configuration` | configuration | [Lesson G](#g-origin-network-access-https-csp-and-edge-controls) | [infra/container/compose.yaml](../infra/container/compose.yaml) |
| `vpn-and-cloudflare` | guidance | [Lesson G](#g-origin-network-access-https-csp-and-edge-controls) | [docs/VPN-TUNNELS.md](../docs/VPN-TUNNELS.md) |
| `binary-obfuscation` | guidance | [Lesson H](#h-hosts-containers-java-and-analysis-tool-containment) | [docs/BINARY-OBFUSCATION.md](../docs/BINARY-OBFUSCATION.md) |
| `release-provenance` | executable | [Lesson L](#l-clean-staging-release-verification-and-controlled-deployment) | [scripts/verify.mjs](../scripts/verify.mjs) |
| `password-manager-lab` | executable | [Lesson C](#c-secrets-dependency-review-and-supported-versions) | [lab/infra-verify.mjs](../lab/infra-verify.mjs) |
| `all-local-control` | executable | [Lesson A](#a-trust-inventory-and-evidence) | [lab/all-local.mjs](../lab/all-local.mjs) |
| `database-row-and-column-isolation` | executable | [Lesson D](#d-input-databases-private-fields-and-replay-across-workers) | [infra/database/schema.sql](../infra/database/schema.sql) |
| `distributed-database-replay` | executable | [Lesson D](#d-input-databases-private-fields-and-replay-across-workers) | [infra/database/schema.sql](../infra/database/schema.sql) |
| `field-envelope-encryption` | executable | [Lesson D](#d-input-databases-private-fields-and-replay-across-workers) | [reference/field-encryption.mjs](../reference/field-encryption.mjs) |
| `billing-offer-eligibility` | executable | [Lesson B](#b-accounts-sessions-machine-identities-and-sensitive-operations) | [reference/billing-offer.mjs](../reference/billing-offer.mjs) |
| `enterprise-policy` | executable | [Lesson K](#k-enterprise-adapters-and-standards-without-overclaiming) | [enterprise/policy/policy.test.mjs](../enterprise/policy/policy.test.mjs) |
| `enterprise-evidence` | executable | [Lesson L](#l-clean-staging-release-verification-and-controlled-deployment) | [enterprise/evidence/evidence.test.mjs](../enterprise/evidence/evidence.test.mjs) |
| `enterprise-supply` | executable | [Lesson L](#l-clean-staging-release-verification-and-controlled-deployment) | [enterprise/supply/supply.test.mjs](../enterprise/supply/supply.test.mjs) |
| `enterprise-secrets` | executable | [Lesson K](#k-enterprise-adapters-and-standards-without-overclaiming) | [enterprise/rotation/rotation.test.mjs](../enterprise/rotation/rotation.test.mjs) |
| `enterprise-runtime` | executable | [Lesson H](#h-hosts-containers-java-and-analysis-tool-containment) | [enterprise/runtime/runtime.test.mjs](../enterprise/runtime/runtime.test.mjs) |
| `distributed-admission` | executable | [Lesson E](#e-uploaded-files-quarantine-scanners-and-storage-isolation) | [enterprise/distributed/admission.test.mjs](../enterprise/distributed/admission.test.mjs) |
| `cloud-kms-adapters` | executable | [Lesson K](#k-enterprise-adapters-and-standards-without-overclaiming) | [enterprise/cloud-kms/cloud-kms.test.mjs](../enterprise/cloud-kms/cloud-kms.test.mjs) |
| `identity-federation` | executable | [Lesson K](#k-enterprise-adapters-and-standards-without-overclaiming) | [enterprise/federation/federation.test.mjs](../enterprise/federation/federation.test.mjs) |
| `siem-export` | executable | [Lesson J](#j-monitoring-incident-response-and-legitimate-near-matches) | [enterprise/operations/siem.test.mjs](../enterprise/operations/siem.test.mjs) |
| `policy-properties` | executable | [Lesson K](#k-enterprise-adapters-and-standards-without-overclaiming) | [enterprise/policy/policy-properties.test.mjs](../enterprise/policy/policy-properties.test.mjs) |
| `nginx-parser-response` | executable | [Lesson G](#g-origin-network-access-https-csp-and-edge-controls) | [enterprise/runtime/nginx-rollout.mjs](../enterprise/runtime/nginx-rollout.mjs) |
| `agent-runtime-boundary` | executable | [Lesson I](#i-ai-agents-mcp-consent-memory-and-action-chains) | [enterprise/agent-runtime/agent-runtime.mjs](../enterprise/agent-runtime/agent-runtime.mjs) |
| `automated-probing-defense` | executable | [Lesson E](#e-uploaded-files-quarantine-scanners-and-storage-isolation) | [enterprise/probe-defense/probe-defense.mjs](../enterprise/probe-defense/probe-defense.mjs) |
| `agent-config-exclusions` | executable | [Lesson C](#c-secrets-dependency-review-and-supported-versions) | [scripts/prepare_production.py](../scripts/prepare_production.py) |
| `database-engine-patching` | executable | [Lesson H](#h-hosts-containers-java-and-analysis-tool-containment) | [lab/database-verify.mjs](../lab/database-verify.mjs) |
| `outbound-and-return-boundaries` | executable | [Lesson D](#d-input-databases-private-fields-and-replay-across-workers) | [enterprise/outbound/outbound.mjs](../enterprise/outbound/outbound.mjs) |
| `recovery-token-lifecycle` | executable | [Lesson B](#b-accounts-sessions-machine-identities-and-sensitive-operations) | [enterprise/recovery/recovery.mjs](../enterprise/recovery/recovery.mjs) |
| `ssh-key-integrity` | configuration | [Lesson H](#h-hosts-containers-java-and-analysis-tool-containment) | [docs/SSH-KEY-INTEGRITY.md](../docs/SSH-KEY-INTEGRITY.md) |
| `service-child-shell-starting-rules` | configuration | [Lesson J](#j-monitoring-incident-response-and-legitimate-near-matches) | [enterprise/runtime/profiles/node-shell.falco.yaml](../enterprise/runtime/profiles/node-shell.falco.yaml) |
| `host-egress-monitoring` | guidance | [Lesson J](#j-monitoring-incident-response-and-legitimate-near-matches) | [docs/HOST-EGRESS-MONITORING.md](../docs/HOST-EGRESS-MONITORING.md) |
| `indicator-handling` | guidance | [Lesson J](#j-monitoring-incident-response-and-legitimate-near-matches) | [docs/INDICATOR-HANDLING.md](../docs/INDICATOR-HANDLING.md) |
| `identity-plane-monitoring` | guidance | [Lesson J](#j-monitoring-incident-response-and-legitimate-near-matches) | [docs/IDENTITY-MONITORING.md](../docs/IDENTITY-MONITORING.md) |
| `host-telemetry-siem-schema` | executable | [Lesson J](#j-monitoring-incident-response-and-legitimate-near-matches) | [enterprise/operations/siem.schema.json](../enterprise/operations/siem.schema.json) |
| `agentic-behavior-review` | executable | [Lesson J](#j-monitoring-incident-response-and-legitimate-near-matches) | [enterprise/detection/detection.mjs](../enterprise/detection/detection.mjs) |
| `behavior-starting-profiles` | configuration | [Lesson J](#j-monitoring-incident-response-and-legitimate-near-matches) | [enterprise/runtime/profiles/agent-tool-spawn.falco.yaml.template](../enterprise/runtime/profiles/agent-tool-spawn.falco.yaml.template) |
| `agent-config-static-review` | executable | [Lesson I](#i-ai-agents-mcp-consent-memory-and-action-chains) | [enterprise/config-review/config-review.mjs](../enterprise/config-review/config-review.mjs) |
| `client-secret-exposure-review` | executable | [Lesson C](#c-secrets-dependency-review-and-supported-versions) | [scripts/client_secret_review.py](../scripts/client_secret_review.py) |
| `directory-identity-review` | guidance | [Lesson J](#j-monitoring-incident-response-and-legitimate-near-matches) | [docs/DIRECTORY-IDENTITY-MONITORING.md](../docs/DIRECTORY-IDENTITY-MONITORING.md) |
| `c2-behavior-review` | guidance | [Lesson J](#j-monitoring-incident-response-and-legitimate-near-matches) | [docs/COMMAND-AND-CONTROL-MONITORING.md](../docs/COMMAND-AND-CONTROL-MONITORING.md) |
| `multistage-agent-boundaries` | guidance | [Lesson I](#i-ai-agents-mcp-consent-memory-and-action-chains) | [docs/AGENTIC-ATTACK-DETECTION.md](../docs/AGENTIC-ATTACK-DETECTION.md) |
| `agentic-probing-countermeasures` | guidance | [Lesson J](#j-monitoring-incident-response-and-legitimate-near-matches) | [docs/AGENTIC-OFFENSE-DEGRADATION.md](../docs/AGENTIC-OFFENSE-DEGRADATION.md) |
| `external-recon-countermeasures` | guidance | [Lesson J](#j-monitoring-incident-response-and-legitimate-near-matches) | [docs/EXTERNAL-RECON-DEGRADATION.md](../docs/EXTERNAL-RECON-DEGRADATION.md) |
| `llm-jailbreak-resilience` | guidance | [Lesson I](#i-ai-agents-mcp-consent-memory-and-action-chains) | [docs/LLM-JAILBREAK-RESILIENCE.md](../docs/LLM-JAILBREAK-RESILIENCE.md) |
| `ai-memory-and-private-cache` | executable | [Lesson I](#i-ai-agents-mcp-consent-memory-and-action-chains) | [enterprise/ai-memory/ai-memory.mjs](../enterprise/ai-memory/ai-memory.mjs) |
| `ai-consent-chain-audit` | executable | [Lesson I](#i-ai-agents-mcp-consent-memory-and-action-chains) | [enterprise/ai-boundaries/mcp-consent.mjs](../enterprise/ai-boundaries/mcp-consent.mjs) |
| `aisvs-applicability-index` | guidance | [Lesson K](#k-enterprise-adapters-and-standards-without-overclaiming) | [docs/AISVS-MAPPING.md](../docs/AISVS-MAPPING.md) |
| `offline-release-attestation` | configuration | [Lesson L](#l-clean-staging-release-verification-and-controlled-deployment) | [.github/workflows/release-attestation.yml](../.github/workflows/release-attestation.yml) |
