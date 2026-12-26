# External review follow-up

The maintainer received an external review of v1.9.5 from Javid Huseynzade ([DarkOnTheWeb](https://github.com/DarkOnTheWeb)) ([LinkedIn](https://www.linkedin.com/in/javid-h-8ab4821ab/)). We thank the reviewer for concrete findings and fixture-based observations. See [contributors](../CONTRIBUTORS.md).

## Review scope

The reviewer reports reading the authorization references, scripts and infrastructure, and running the listed Windows reference/script suites on Node.js 24.20 and Python 3.14. Those are reviewer-reported observations. Enterprise and laboratory modules received structural/documentation inspection rather than detailed line-by-line review; the reviewer did not run the Docker/Linux laboratory or Nginx harness. This contribution is not a full-repository audit or security certification.

## Changes and distinguishing checks

| Review item | Reference change or integration requirement | Acceptance boundary |
| --- | --- | --- |
| Password correctness exposed before CAPTCHA | Correct, incorrect and unknown credentials receive the same CAPTCHA-stage response. A server-private verdict is applied after challenge verification. | Core regressions distinguish all outcomes and prohibit TOTP advancement without both checks. Response-shape tests do not prove complete timing noninterference. |
| Unauthenticated account-wide lockout | Source and source/identity budgets replace the independent identity-wide hard gate. Actual password-stage attempts have their own admission budget. | Cross-source victim access, same-source stuffing, stage and persisted-state tests. Distributed infrastructure admission and monitoring remain deployment work. |
| Stolen bearer-session replay | Optional trusted session-context policy applies to session authorization, step-up and dispatch; context is out-of-band. | Bound mode rejects absent/mismatched context. Compatibility bearer mode remains explicit; source/device hints do not prove possession and may change legitimately. |
| Password work factor and migration | New versioned records use fixed scrypt N=131072, r=8, p=1; supported legacy records remain verifiable and can upgrade after challenge verification. | Invalid/unbounded profiles rejected; legacy state, valid/invalid upgrade paths and persistence tested. Correct-password-only additional KDF work before CAPTCHA is avoided. |
| Archive KDF compatibility | New writes use AMQICENC2; the reader maps AMQICENC1 to its original fixed profile. | Independent old fixtures and v2 direct/stream interoperability, tamper/truncation and publication-on-success assertions. Old readers do not read new v2 archives. |
| Incomplete secret-pattern coverage | Both Python review paths share bounded provider-token patterns, with metadata-only findings. | Positive, placeholder, punctuation and near-match cases. Validity, encoded/unknown tokens and complete history coverage are outside the heuristic. |
| Client-controlled download type | The store's download result uses application/octet-stream even for restored legacy metadata. | HTML/SVG/JavaScript fixtures preserve bytes/hash while returning the conservative type. The existing lab HTTP handler already forced attachment/octet-stream; this closes an API-default adoption risk. |
| Website-dependent signature verification | An additive GitHub provenance workflow and [offline procedure](OFFLINE-VERIFICATION.md) bind an actually issued bundle to exact registry bytes and repository/workflow identity. | Static workflow/tag/byte-comparison checks are distinct from hosted OIDC issuance and actual offline verification. It is not a verifier for the maintainer's post-quantum signature. |

## Operational guidance clarified

- PoW difficulty 12 represents approximately 4096 hash trials on average under the uniform-hash model. It is a small friction setting, not a standalone bot or DDoS defense. Select bounded cost against actual legitimate-client and service budgets; combine it with quotas, identity, replay protection and ingress limits.
- The Nginx API/MCP 10-requests-per-minute setting remains an explicit starting example. Tune rate and burst for front-end workloads, NAT/shared addresses and trusted-proxy routing, then validate normal and excessive traffic. No universal rate is prescribed.
- Pin and qualify Node.js and the storage API. SQLite API stability differs by Node release; the original Node 22.14 baseline is experimental. Runtime upgrades, production migrations, retention and storage failover require acceptance in the target environment.
- The [README integration requirements](../README.md#integration-requirements) promote trusted source derivation, browser cookies/CSRF, asynchronous CAPTCHA receipts, factor storage, enrollment and recovery.

## Evidence and limitations

The module suites, fixed verifier and laboratory produce source-bound completion records. See [validation](VALIDATION.md) for actual runs and omissions and [the per-file matrix](VALIDATION-MATRIX.md) for validation methods. A reference test uses synthetic identities and owned isolated services; it does not establish protection of a live deployment. External scans and registry signatures are separate release stages. New bytes require new observations and a newly signed registry.
