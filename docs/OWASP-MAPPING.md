# OWASP mapping for developers

This guide connects the kit's examples, templates, and adoption guidance to selected OWASP requirements and risk categories. Use it to identify integration work and plan verification of your application. A related requirement is a review target, not a passed requirement.

The mapping is pinned to **OWASP ASVS 5.0.0** (published 30 May 2025) and **OWASP Top 10:2025**, checked against their official sources on 12 November 2026. Requirement identifiers use OWASP's versioned form, for example `v5.0.0-8.2.1`. The [ASVS release overview](https://asvs.owasp.org/), [pinned English requirements JSON](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.json), and [Top 10:2025](https://top10.owasp.org/2025/) are the reference sources.

This is a source-based cross-reference, not an OWASP certification, an ASVS assessment, achievement of an ASVS level, or a security guarantee. The Top 10 is an awareness document, not a complete verification checklist. Local checks and their environments are recorded separately in [VALIDATION.md](VALIDATION.md).

## Reading the status

- **Example**: executable behavior exists within the documented sample's boundaries. Product integration and verification remain necessary.
- **Template**: the kit generates or supplies configuration; deployment and target-specific verification remain necessary.
- **Guidance**: instructions describe work that the adopting application or operator must implement.
- **Unassessed**: this mapping does not establish an implemented control or a verification result.

Every row below is a **partial relationship**. It does not claim that the entire referenced requirement is satisfied.

## Features and selected ASVS requirements

| Kit feature and source evidence | Related ASVS 5.0.0 identifiers | Status and remaining work |
| --- | --- | --- |
| [Server login stages](../reference/core.mjs): password, CAPTCHA, TOTP, and session issuance use expiring, single-use stage tickets. | `v5.0.0-2.3.1`, `v5.0.0-6.3.3` | **Example.** Replace synthetic adapters; implement enrollment, recovery, alternate authentication paths, and their controls. TOTP is not phishing-resistant authentication. |
| [Login and step-up limits](../reference/core.mjs), with [Nginx limits](../infra/nginx/nginx.conf.template). | `v5.0.0-6.3.1`, `v5.0.0-2.4.1` | **Example + template.** Validate source attribution, lockout abuse, workload limits, and distributed behavior for the application. CAPTCHA alone is not an anti-automation assessment. |
| [TOTP consumption](../reference/core.mjs) persists the accepted counter and uses the server clock. | `v5.0.0-6.5.1`, `v5.0.0-6.5.8` | **Example.** Protect factor seeds and the clock; review time-window policy separately. The sample accepts adjacent time steps, so this row does not claim `v5.0.0-6.5.5`. |
| [Password hashing and random tokens](../reference/crypto.mjs): salted scrypt and Node cryptographic randomness. | `v5.0.0-11.4.2`, `v5.0.0-7.2.3` | **Example.** Assess KDF parameters and concurrency on the target system. Password changes, breached-password checks, and a complete password policy are separate work. |
| [Session checks, expiry, logout, and user revocation](../reference/core.mjs) run on the server. | `v5.0.0-7.2.1`, `v5.0.0-7.4.1`, `v5.0.0-7.4.2` | **Example.** Add browser/transport protection, session lifecycle policy, persistent reliable storage, and retention. A fixed expiry does not implement inactivity timeout. |
| [Current key/user scopes, fixed tools, and synthetic record ownership](../reference/core.mjs). | `v5.0.0-8.2.1`, `v5.0.0-8.2.2`, `v5.0.0-8.3.1`, `v5.0.0-8.3.2` | **Example.** Define application resource and field permissions; authorize every real handler. The sample object check does not establish tenant isolation. |
| [Sensitive-operation grants](../reference/core.mjs) bind fresh TOTP to session, action, arguments, and operation identifier. | `v5.0.0-7.5.3`, `v5.0.0-2.3.3` | **Example.** Grants and results share the sample SQLite transaction. Real destructive operations require an independently trusted verifier and separately reviewed execution boundary. One user's step-up is not multi-user approval. |
| [Ed25519 request signatures](../reference/crypto.mjs) and [verification](../reference/core.mjs) bind request bytes, audience, timestamp, and persisted nonces. | `v5.0.0-6.7.2`, `v5.0.0-11.6.1` | **Example.** Protect key registration, rotation, and private keys; reconstruct the actual received request correctly. This internal protocol does not implement OAuth, OIDC, or complete MCP authorization. |
| [Restricted inputs, parameterized SQLite queries, and transaction rollback](../reference/core.mjs). | `v5.0.0-1.2.4`, `v5.0.0-2.2.1`, `v5.0.0-2.2.2`, `v5.0.0-16.5.3` | **Example.** Review new queries and handlers. The transaction covers only its local database; an external effect needs durable outcome reconciliation. Other injection contexts remain unassessed. |
| [AES-256-GCM archive encryption](../scripts/archive_crypto.mjs), [backup orchestration](../scripts/secure_backup.mjs), and [manifest/restore checks](../scripts/backup.py). | `v5.0.0-11.3.2`, `v5.0.0-11.3.3`, `v5.0.0-11.3.4`, `v5.0.0-11.4.4` | **Example.** Protect temporary plaintext, recovery keys, provenance, and backup storage. Use native consistent database snapshots. A file hash alone does not authenticate the backup publisher. Recovery objectives and disaster recovery remain application work. |
| [Hidden terminal input](../scripts/protected_input.mjs) and [secret-handling procedure](OPERATIONS.md). | `v5.0.0-13.3.1`, `v5.0.0-13.3.2` | **Example + guidance.** A local encrypted record is not a complete vault or secret lifecycle. An agent with full access under the same OS user is not isolated; use a separate trusted consumer/account or external store. |
| [Nginx HTTPS and browser headers](../infra/nginx/nginx.conf.template): TLS 1.2/1.3, CSP, HSTS, nosniff, referrer policy, and framing restrictions. | `v5.0.0-12.1.1`, `v5.0.0-12.2.1`, `v5.0.0-3.4.1`, `v5.0.0-3.4.3`, `v5.0.0-3.4.4`, `v5.0.0-3.4.5`, `v5.0.0-3.4.6` | **Template.** Verify actual certificates, protocol/cipher preferences, all response paths, and application compatibility. HSTS has no subdomain directive; CSP has no nonce/hash-per-response or reporting endpoint. Internal HTTP is not encrypted by this template. |
| [Deny-by-default routes, protected paths, and explicit proxy trust](../infra/nginx/render.py). | `v5.0.0-13.4.3`, `v5.0.0-13.4.5`, `v5.0.0-15.3.4` | **Template.** Review every added route and proxy range. Peer and restored-client allowlists have different trust boundaries. Network location does not replace user or object authorization. |
| [Pinned container image and runtime restrictions](../infra/container/compose.yaml), [SSH template](../infra/ssh/00-security.conf.template), and [firewall generator](../infra/firewall/render.py). | `v5.0.0-13.2.2`, `v5.0.0-15.2.5`; SSH also relates to `v5.0.0-12.3.1` | **Template + guidance.** Verify effective privileges, reachability, recovery, and all actual connections. A container shares the host kernel. These files do not establish sandbox isolation or encryption of every backend connection. |
| [Dependency quarantine](OPERATIONS.md#dependency-quarantine), [static archive inspection](../infra/container/quarantine.py), and [version evidence](VERSIONS.md). | `v5.0.0-15.1.1`, `v5.0.0-15.1.2`, `v5.0.0-15.2.1`, `v5.0.0-15.2.4` | **Example + guidance.** Define remediation deadlines, complete the component/transitive inventory, verify publisher provenance, and assess vulnerabilities. Currency, a digest, or offline inspection alone does not establish dependency safety. |
| [Production payload preparation](../scripts/prepare_production.py) excludes development material and checks selected text for common secret patterns. | `v5.0.0-13.4.1`, `v5.0.0-15.2.3`, `v5.0.0-13.3.1` | **Example.** Review exact output membership and the final artifact independently. Pattern checks have format/coverage limits and do not replace secret review, revocation, or rotation. |
| [Audit and recovery requirements](SECURITY-MODEL.md#observability-and-recovery); [minimal Nginx access log](../infra/nginx/nginx.conf.template). | `v5.0.0-16.1.1`, `v5.0.0-16.2.5`, `v5.0.0-16.3.1`, `v5.0.0-16.3.2`, `v5.0.0-16.4.3` | **Guidance + limited template.** Application security-event collection, protected central storage, correlation, detection, and alerting remain unimplemented here. The minimal access log does not provide an application audit trail. |

## OWASP Top 10:2025 cross-reference

The associations below are this kit's interpretation of its features against OWASP's categories. They are not OWASP-endorsed coverage results. Category names and numbering belong to the [2025 edition](https://top10.owasp.org/2025/).

| Category | Relevant kit material | Boundary to address in the application |
| --- | --- | --- |
| [A01:2025 Broken Access Control](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/) | Scopes, server checks, revocation, synthetic ownership, and ingress restrictions. | Complete object/field/tenant policies, CSRF, and SSRF protection. The fixed-endpoint HTTPS reference adds a narrow connect-time SSRF boundary; arbitrary outbound URLs and unsupported protocols remain integration work. |
| [A02:2025 Security Misconfiguration](https://top10.owasp.org/2025/A02_2025-Security_Misconfiguration/) | Nginx, SSH, firewall, container templates, and release exclusions. | Verify effective target configuration, routes, certificates, permissions, and recovery. |
| [A03:2025 Software Supply Chain Failures](https://top10.owasp.org/2025/A03_2025-Software_Supply_Chain_Failures/) | Quarantine, inventory, image digests, and dated version reports. | Complete provenance, vulnerability management, build/repository integrity, and update policy. |
| [A04:2025 Cryptographic Failures](https://top10.owasp.org/2025/A04_2025-Cryptographic_Failures/) | Node cryptography, password KDF, AES-GCM, and TLS template. | Define data classification, key lifecycle, certificate trust, and recovery. |
| [A05:2025 Injection](https://top10.owasp.org/2025/A05_2025-Injection/) | Parameterized sample queries, restricted tool arguments, and CSP defense in depth. | Review application SQL, shell, HTML/DOM, templates, and other interpreters; CSP does not replace output encoding. |
| [A06:2025 Insecure Design](https://top10.owasp.org/2025/A06_2025-Insecure_Design/) | Explicit trust boundaries, ordered stages, exact-action grants, and retry contract. | Perform application threat modeling and abuse-case review; validate business-specific limits. |
| [A07:2025 Authentication Failures](https://top10.owasp.org/2025/A07_2025-Authentication_Failures/) | Password/TOTP flow, limits, expiry, and revocation. | Integrate enrollment, recovery, factor protection, browser sessions, and transport authentication. |
| [A08:2025 Software or Data Integrity Failures](https://top10.owasp.org/2025/A08_2025-Software_or_Data_Integrity_Failures/) | Signed internal requests, authenticated archives, digest-bound dependency decisions, and payload manifests. | Authenticate release/dependency provenance and protect the pipeline. A manifest alone is not a signature. |
| [A09:2025 Security Logging and Alerting Failures](https://top10.owasp.org/2025/A09_2025-Security_Logging_and_Alerting_Failures/) | Audit guidance and minimal ingress logs. | Implement and test security events, protected transport/storage, alerts, and response ownership. No complete logging/alerting subsystem is supplied. |
| [A10:2025 Mishandling of Exceptional Conditions](https://top10.owasp.org/2025/A10_2025-Mishandling_of_Exceptional_Conditions/) | Local rollback, synchronous adapter checks, bounded inputs, and preserved operation results. | Test dependency failures, timeouts, resource exhaustion, generic external errors, and unknown external outcomes. The core is not an application-wide exception handler. |

## Website form-input example

[pii-input.mjs](../reference/pii-input.mjs) adds bounded contact-field validation and a fixed parameterized SQLite insert. Its regression tests store hostile-looking message strings as data without executing them. The [web input guide](WEB-INPUT-PROTECTION.md) relates this to A05 injection prevention and A01 authorization boundaries, safe HTML output and constrained application containers. Actual HTTP/CSRF checks, browser rendering, database permissions and production privacy controls remain application integration work.

## Binary resilience, VPN and delivery process

The [binary guide](BINARY-OBFUSCATION.md) separately references OWASP MASVS/MASTG for mobile resilience and NIST SSDF 1.1 for build/test/release practices. Symbol stripping is not an access-control measure and does not close an ASVS requirement or Top 10 category by itself. [VPN administration](VPN-TUNNELS.md) complements network access control but retains application authentication and authorization. [Deployment](DEPLOYMENT.md) and [GitHub releases](GITHUB-RELEASES.md) preserve the integrity, configuration and recovery boundaries described above; no new certification or complete category coverage is asserted.

## Plan verification before adoption

Choose the ASVS requirements applicable to your complete application and its risk, then record each requirement's implementation owner, evidence, result, and exclusions. Start from the full [ASVS 5.0.0 release](https://github.com/OWASP/ASVS/tree/v5.0.0), not only this selected list.

In particular, assess browser cookies and CSRF, SSRF (`v5.0.0-1.3.6`), recovery and factor enrollment, HTTP/MCP/OAuth integration, application logging, data retention, and operational failure handling. These boundaries are described in the [security model](SECURITY-MODEL.md) and [core integration guide](../reference/README.md). A passing kit test does not establish the behavior of an untested application integration or deployed environment.

## Attribution and licensing

OWASP ASVS 5.0.0 is by the OWASP ASVS project and contributors. The external standard is under [Creative Commons Attribution-ShareAlike 4.0 International](https://creativecommons.org/licenses/by-sa/4.0/); see its [pinned license](https://github.com/OWASP/ASVS/blob/v5.0.0/LICENSE.md). This guide references requirement identifiers and links to the standard. Its descriptions explain this kit's own code, configuration, and integration boundaries; requirement text is not reproduced.

OWASP Top 10:2025 is by the OWASP Top 10 Team. The external document is under [Creative Commons Attribution 3.0 Unported](https://creativecommons.org/licenses/by/3.0/), as stated on the [official 2025 site](https://top10.owasp.org/2025/). Category names are used as references. This project's original mapping, code descriptions, and integration notes are covered by the repository's [MIT license](../LICENSE). Referencing these standards does not imply OWASP endorsement.

## v1.8 application and engine references

The [outbound/return reference](../enterprise/outbound/README.md) relates to CWE-918/CWE-601 and [OWASP SSRF](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)/[redirect guidance](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html). The [recovery reference](../enterprise/recovery/README.md) relates to CWE-640 and [forgot-password guidance](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html). These scoped implementations do not close every A01/A07 integration requirement. [Native engine patching](DATABASE-ENGINE-PATCHING.md) remains a separate SI-2/CM-8 obligation; grants/RLS do not fix the server engine.

## Host telemetry references

[SSH integrity](SSH-KEY-INTEGRITY.md), [host egress](HOST-EGRESS-MONITORING.md), [indicator handling](INDICATOR-HANDLING.md), [identity review](IDENTITY-MONITORING.md) and [SIEM field support](../enterprise/operations/README.md) complement the application references. Their selected NIST and ATT&CK relationships and evidence limits are recorded in [SECURITY.md](../SECURITY.md#host-integrity-egress-and-identity-review). Static profile/schema tests do not establish an ASVS assessment, deployed collection or detection quality.

## v1.9 behavior and pre-admission review

[Behavior detection](AGENTIC-ATTACK-DETECTION.md), [agent configuration review](AGENT-CONFIG-REVIEW.md) and [client-exposed secrets](CLIENT-SECRET-EXPOSURE.md) complement the existing monitoring, excessive-agency, supply-chain and credential-handling relationships. See [SECURITY.md](../SECURITY.md#behavior-and-static-review-in-v190) for evidence boundaries. No new technique identifier is asserted from an unverified source snapshot; current framework identifiers must be checked before adding a publication mapping.

## v1.9.3 identity, channel and model-input boundaries

[Directory review](DIRECTORY-IDENTITY-MONITORING.md),
[C2-like channel review](COMMAND-AND-CONTROL-MONITORING.md) and
[multi-stage correlation](AGENTIC-ATTACK-DETECTION.md#multi-stage-bursts-and-persistence-follow-on)
are source-reviewed operator procedures. Selected NIST and confirmed ATT&CK
relationships are dated and bounded in [SECURITY.md](../SECURITY.md#directory-c2-and-agent-boundaries-in-v193).
Neither timing nor encrypted transport by itself establishes a technique.

[OWASP LLM01:2025](https://genai.owasp.org/llmrisk/llm01-prompt-injection/)
supports treating tool/browser/crawl output as untrusted data with layered,
backend-aware message handling and an independent action boundary.
[LLM06:2025](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/)
supports least capability/privilege and separate downstream authorization for
high-impact tools. The [manual capability gate](AGENT-CONFIG-REVIEW.md#manual-admission-for-high-risk-capabilities)
and [runtime procedure](AI-AGENT-RUNTIME.md#untrusted-tool-output-and-role-boundaries)
describe those adoption requirements. No new executable gate, sanitizer or
ASVS-conformance assertion follows from these mappings.

## Operation budgets and selective-response guidance

The [countermeasure guide](AGENTIC-OFFENSE-DEGRADATION.md) adds source-reviewed
design guidance, not new enforcement. Its dated source table in
[SECURITY.md](../SECURITY.md#operation-budgets-and-monitored-decoys) distinguishes
OWASP Top 10:2025, API Top 10:2023 and the fixed ASVS v5.0.0 tag. Earlier mapping
editions retain their original context; numbers must not be translated between
editions by position.

API4/6 address resource/sensitive-flow abuse and API7 SSRF. ASVS 2.4.1/2.4.2
cover application/business-flow anti-automation. V6 6.1.1/6.3.1 applies to
documented authentication defenses and malicious account-lockout prevention;
these are not generic requirements for every scanner or operation budget. 6.6.3
and 6.6.4 apply specifically to out-of-band codes and push MFA. They do not
mandate this document's counter-reset algorithm or certify generic CAPTCHA.
MITRE Engage supports an owned, instrumented process; isolated decoys and their
efficacy remain target verification. No new ATT&CK/ATLAS/D3FEND identifier is
introduced from that earlier operation-budget countermeasure note.

## External exposure and LLM resilience guidance

[External reconnaissance](EXTERNAL-RECON-DEGRADATION.md) maps asset inventory and configuration to API8:2023/API9:2023, with ATT&CK T1596.003 passive certificate research and T1595 active scanning as contextual threat categories. Certificate logs are append-only; suppressing an optional banner does not patch the running software. Decoys and correlation need owned deployment evidence and legitimate near matches.

[LLM resilience](LLM-JAILBREAK-RESILIENCE.md) uses the explicitly versioned [OWASP 2026 publication](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/): LLM01 prompt injection, LLM02 disclosure, LLM03 excessive agency, LLM06 unbounded consumption and LLM10 improper output handling. Earlier explicitly dated 2025 IDs remain historical references, not a position-based crosswalk. MITRE ATLAS 2026.10 AML.T0051.000/.001 and AML.T0054 distinguish direct/indirect injection and jailbreaks. These are guidance mappings; no new semantic detector or host enforcement is established.

## AISVS verification mapping

The [AISVS 1.01 mapping](AISVS-MAPPING.md) and [machine-readable index](../verification/aisvs-v1.01.json) pin the exact upstream release and distinguish every active requirement's applicability, current evidence and gap. Selected independent memory/cache and MCP/action/audit references support partial technical checks. The full index is not a passed assessment or certification, and an upstream level is not a kit-achieved level. Preserve the mapping files' CC BY-SA license and attribution separately from MIT software.
