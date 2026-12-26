# Security basics, explained simply

For a step-by-step course with an AI agent, start with the [learning path](LEARNING-PATH.md). This page is the plain-language concept reference; the learning path adds practice, evidence checkpoints and integration exercises.

This guide is for developers who are new to cybersecurity. Imagine that you are building a small website where visitors send a contact form and staff sign in to manage requests. The same ideas apply to many apps and APIs.

Security is a set of cooperating checks. A locked front door does not help if a window is open. Each section below explains one check, a simple example, and its limits. The linked guides contain the actual procedures and tested scope. This kit provides basic protection, not a guarantee that a system cannot be attacked.

To try the mechanisms yourself, use the [one-command laboratory](ALL-LAB.md). Its JSON plan shows which checks run locally and which require an external provider or manual step. A successful local test does not automatically validate your production configuration.

## 1. Decide who may do what

**Authentication** asks who is signing in. **Authorization** asks what that person may do. They are different checks.

Example: a support employee can read assigned messages but cannot delete the entire database. Knowing the employee's identity is not permission to do everything.

The server must check permission on every protected action, even when the interface hides the button. A visitor can send a request without using your buttons. See the [authorization core](../reference/README.md).

## 2. Login stages, CAPTCHA and 2FA

A password is one way to prove identity. A time-based one-time password, or **TOTP**, adds a code from a separate authenticator. **2FA** means two different factors, not simply typing the same password twice.

Example: staff enter their login, password, CAPTCHA result and authenticator code. The server confirms each stage in order. The browser cannot skip straight to the final stage by hiding earlier screens.

CAPTCHA makes some automated abuse harder; it does not establish who the visitor is. 2FA reduces the value of a stolen password, but phishing, stolen sessions and unsafe recovery can still defeat the overall system. Recovery and device enrollment need protection too. See [login integration](../reference/README.md).

## 3. Fresh approval for a dangerous action

A successful login should not authorize every future destructive operation. Ask for a fresh second-factor check when the risk justifies it, and bind approval to the exact operation.

Example: approval to delete test record 42 is not approval to delete the production database. An expired or already used approval must not work again.

The real server verifies the factor. An AI message saying "approved" or a JSON field named `approved` is not proof. The app also needs a reliable operation record so a network retry does not repeat a deletion. See [sensitive operations](../reference/README.md).

## 4. Machine keys and SSH keys

Public-key cryptography uses two related pieces: a private key kept by its owner and a public key that other systems can use to verify proof from that owner.

Example: a deployment machine signs a request with its Ed25519 private key. The server checks it using the registered public key. The signature must cover the intended request, and old requests must not be reusable.

SSH can also use Ed25519 keys for administrator access. Machine API signatures and SSH are separate protocols: a key in one system does not automatically grant access to the other. Never send a private key to the server as proof or paste it into a chat. See [machine requests](../reference/README.md) and [initial deployment](INITIAL-DEPLOYMENT.md).

Key-only SSH checks who may enter; it does not notice someone later adding another accepted key. Keep an approved fingerprint inventory and review changes to the trust files and their permissions using [SSH key integrity](SSH-KEY-INTEGRITY.md), while preserving a recovery console.

## 5. Keep passwords and other secrets out of source code

A secret is information such as a database password, API token or private key. Your application should obtain it through a protected runtime mechanism, not from public code.

Example: the code knows the name of a secret it needs; the deployment's secret manager provides its value to the authorized service. A sample configuration explains the setting without containing the real password.

The [protected-input skill](../skills/protected-terminal-input/SKILL.md) helps an operator enter secrets without echoing them. That does not make an all-powerful AI running as the same OS user unable to read the resulting files. Strong separation needs a separate trusted account, process boundary or external secret manager. See [operations](OPERATIONS.md).

## 6. Use a password manager carefully

KeePassXC stores passwords in an encrypted database. A strong master password and safely managed recovery materials help protect it.

Example: use a unique password for each service and keep the password database out of your Git repository. If you use a separate key file, losing both the recovery path and the required key can lock you out.

An unlocked password manager on a compromised computer cannot guarantee secrecy. Back up the database and protect its recovery method separately. See [KeePassXC](KEEPASSXC.md).

## 7. Encrypt and restore backups

A backup is a separate recoverable copy. Encryption makes its contents difficult to read without the right key. This kit uses AES-256-GCM for its encrypted archive workflow.

Example: if a disk fails, restore yesterday's backup into a test location and check that the needed records are actually present. A file called `backup.zip` is not proof that recovery works.

A running database needs its own consistent dump or snapshot; simply copying open files may produce an unusable backup. Keep the decryption key recoverable and separate from the backup. Deleting backups is a dangerous action with its own approval. See [backup operations](OPERATIONS.md).

## 8. HTTPS, proxying and direct-IP access

HTTPS protects communication with the named server and helps the browser verify its identity. A reverse proxy can stand in front of your application and enforce an additional access boundary.

Example: visitors use `https://your-owned-domain.example`, while the application listens only on an internal address. An unexpected hostname or direct request to the origin IP should not expose the application.

A proxy does not erase old DNS records or guarantee that nobody discovers the origin address. Protect the origin even if its address becomes known. Keep certificate and hostname checks; do not disable them to make a connection succeed. See [initial deployment](INITIAL-DEPLOYMENT.md).

## 9. Firewalls, accounts and closed ports

A firewall decides which network connections may reach a machine. An operating-system account decides what a process can do after it is running.

Example: allow the public web ports through the intended proxy path, but allow SSH only from approved administrative sources. Use a dedicated administrator account and verify key-based access before removing an old login method.

Nginx does not protect every port on a machine. SSH authentication belongs to SSH, and a firewall controls network reachability. Keep an independent recovery console so a mistaken rule does not lock you out. See [server setup](INITIAL-DEPLOYMENT.md).

## 10. Nginx routes, protected files and allowlists

A route is a URL path your server deliberately supports. An allowlist names the sources or actions you permit; everything else can be denied.

Example: the site serves its public homepage but refuses requests for `.env`, Git internals, database dumps or private configuration. A `403` response means the request is forbidden.

Even an allowed visitor should not read secret files. Headers claiming to contain a visitor's IP are trustworthy only when a specifically trusted proxy overwrites them. See [infrastructure](INFRASTRUCTURE.md).

## 11. Rate limits and 429 responses

A rate limit restricts how quickly a client can make requests. `429` means the client has exceeded a limit and should slow down according to the service's retry policy.

Example: a public page and an expensive API need different limits. Ten requests per minute might be sensible as an initial API example, but unusable for a busy application.

Tune limits for real traffic and shared IP addresses. A rate limit does not prove that an allowed request is authorized or harmless. See [Nginx limits](INFRASTRUCTURE.md).

## 12. CSP and safe browser output

A Content Security Policy, or **CSP**, tells the browser which kinds of scripts and resources the page permits.

Example: the page normally loads scripts from its own site. A stricter policy can block an unexpected inline script. Third-party CAPTCHA and other integrations need deliberate policy changes.

CSP is an extra layer, not permission to insert untrusted input as HTML. Use plain-text output or the correct escaping for the destination. Test error pages as well as successful pages. See [infrastructure](INFRASTRUCTURE.md) and [web input protection](WEB-INPUT-PROTECTION.md).

## 13. Personal-data form fields are data, not code

A form field can contain text that resembles SQL, HTML or a shell command. The safe design prevents that text from becoming an instruction.

Example: the database query is fixed, and the visitor's message is supplied separately as a bound value. A message saying `DROP TABLE` stays a message. When displaying it, the browser receives plain text rather than new HTML to execute.

Names, email addresses and phones also have field-specific format and size checks. Those checks do not replace safe database queries. Free-form text needs safe handling every time it is displayed, emailed or exported. See the [tested form module](../reference/pii-input.mjs) and [full explanation](WEB-INPUT-PROTECTION.md).

## 14. Containers reduce exposure

A container packages an application with an isolated view of some system resources. A non-root identity, limited permissions, restricted network, read-only code files and resource limits reduce what a compromised application can reach.

Example: a contact-form handler runs in a container that has no Docker control socket, cannot rewrite its own code, and can reach only the required database. It also uses the safe form handling from the previous section.

A container still executes code and shares the host kernel. Removing a shell does not make code execution impossible, and a container does not fix a SQL-injection bug. Untrusted code may require a stronger separate sandbox. See [container guidance](INFRASTRUCTURE.md).

## 15. VPN access for administrators

A VPN adds a protected network path between approved devices. WireSock is a Windows client for a WireGuard-compatible endpoint; Tailscale manages connections and policy between enrolled devices.

Example: an administrator reaches SSH through a private tunnel address, while strangers on the internet cannot reach that administrative path.

The firewall, SSH keys and application permissions still apply. A subnet router also needs correct forwarding and return routes; a router may hide the original client's address through NAT. A tunnel is not a guarantee of anonymity. See [VPN tunnels](VPN-TUNNELS.md).

## 16. Review dependencies and update supported versions

A dependency is someone else's code that your app uses. Downloading it can also bring install scripts and other executable content into your build.

Example: download an exact package into a controlled area, check its source/version and expected digest, inspect it without running it, then approve the exact object for the build. Use separate download and execution environments where needed.

AI can help review evidence but cannot guarantee that a package is safe. A checksum only proves that bytes match a reference, so the source of that reference matters. A newer version is not automatically compatible or vulnerability-free. See [dependency review](OPERATIONS.md) and [version checks](VERSIONS.md).

## 17. Binary obfuscation is a speed bump

Obfuscation changes a compiled program to make some analysis harder. Removing debug symbols reduces exposed diagnostic metadata, but is not the same as hiding the program's logic.

Example: ship a release binary without private debug files, while retaining matching symbols securely so your team can understand a crash. If you rename code elements, test features that discover them dynamically.

Do not embed a secret and assume that obfuscation protects it. Test the transformed binary and sign/hash the final bytes after transformations. See [binary protection](BINARY-OBFUSCATION.md).

## 18. Antivirus is another check

ClamAV can detect some known malicious content. Keep both its engine and detection database up to date.

Example: an uploaded file stays in private quarantine until required checks finish. A scan error or a file that could not be fully inspected is not automatically a clean result.

No antivirus catches everything. Do not expose its scanning daemon to the internet or automatically delete important data on a detection. See [ClamAV guidance](SERVICE-PROTECTION.md#clamav-on-a-server).

## 19. Redis can share short-lived security state

Several copies of an application may need to share counters and challenge records. Redis can provide that shared state quickly.

Example: three API replicas consult the same rate counter instead of each granting a client a separate allowance. Updates must be atomic so simultaneous requests do not bypass the check.

Protect Redis with private reachability, authentication/ACLs and TLS where required. Losing a replay marker through eviction or failover can weaken a check; plan for that failure. Redis is not automatically a secure secret store or a reliable record of completed destructive operations. See [Redis guidance](SERVICE-PROTECTION.md#redis-as-shared-security-state).

## 20. Request proof of work adds a cost

A proof-of-work challenge asks a client to do a bounded amount of computation before the server accepts selected expensive work.

Example: a gateway checks a short-lived puzzle bound to one request, consumes it once, then performs the usual authentication and permission checks. It also limits how often clients can ask for puzzles.

Powerful attackers can still compute solutions, and excessive difficulty harms legitimate users. Explain the computation, allow cancellation and provide a suitable accessible path. A solved puzzle does not make input safe or replace CAPTCHA, 2FA or container isolation. See [request admission](SERVICE-PROTECTION.md#request-proof-of-work-at-a-gateway).

## 21. Prepare a clean release

A development folder often contains files that do not belong in production: local settings, debug output, caches, secrets and test data.

Example: create a new release folder containing only approved application files and notices. Check the result without deleting your working source. A public source release can intentionally include tests and documentation that a running application does not need.

`.gitignore` helps avoid adding some files to Git, but does not remove old committed files or secrets from history. Rotate exposed credentials. See [production preparation](PRODUCTION.md).

## 22. Hashes, signatures and the file registry

A SHA-256 hash is a fingerprint of file bytes. A registry lists expected fingerprints and paths. A signature helps establish who approved that exact registry.

Example: first verify the maintainer's signature through the documented trusted method, then compare each downloaded file with the registry and look for unexpected extra files.

A malicious person could replace both a file and an unsigned checksum list. Matching hashes alone do not prove who made the files or that the code is safe. Changing any registered file requires a new hash and registry signature. See [release verification](RELEASE-VERIFICATION.md).

## 23. Publish a versioned GitHub release

A Git tag identifies a source snapshot. A GitHub release adds notes and downloadable artifacts to a tag.

Example: publish `v1.1.0` only after its source, archives, registry and signatures have been checked. Download the uploaded assets again and verify them instead of assuming an upload succeeded perfectly.

README explains use and limitations, SECURITY explains private vulnerability reporting, and LICENSE states the permission terms. Preserve third-party notices. Do not move a published version tag to different code as a quiet repair. See [GitHub releases](GITHUB-RELEASES.md).

## 24. Deploy, observe and be able to roll back

Deployment means installing and activating a specific release on a real target. It is different from uploading files to GitHub.

Example: verify the release, create a consistent recoverable backup, stage the new version, run approved migrations, switch traffic carefully, and check the real public/private request paths. Keep the previous working version available.

Rolling back a program does not necessarily roll back its database. Restoring an old database can lose newer records. Plan those decisions before the change, keep an operator available, and stop if acceptance checks fail. See [secure deployment](DEPLOYMENT.md).

## 25. Report vulnerabilities and interpret evidence honestly

If you find a weakness, report it privately through [SECURITY.md](../SECURITY.md) with a safe reproduction and no real credentials or personal data.

Example: "this specific test request bypassed this check on this version" is useful evidence. "No one can ever hack this" is not a test result.

The [validation record](VALIDATION.md) distinguishes executed tests from templates and untested production integration. [Operational threat data](../THREAT-DATA.md) describes observed requests and policy decisions from one deployment; those counts do not prove that every request was an intrusion or that another deployment has the same protection.

## 26. An external layer: Cloudflare and caching

Cloudflare can stand between visitors and your origin server. Its edge can filter some unwanted traffic and answer repeated requests for public files from a cache, so the origin does less work.

Example: many visitors can receive the same public logo from the cache. Each person's account page must remain private and must not be served to another visitor from a shared cache.

A DDoS attack tries to exhaust a resource using traffic from many sources: network capacity, connections or expensive application work. Edge protection and safe caching help at different stages, but the origin still needs closed bypass paths, safe code and appropriate limits. Not every traffic spike is an attack. See the [Cloudflare walkthrough](CLOUDFLARE-EDGE.md) for the mechanisms, safe cache exclusions and verification steps.

## 27. Keep incoming files away from primary storage

A new upload is untrusted. Receive it in a separate quarantine area that cannot overwrite application code, existing customer files or approved downloads.

Example: the upload receiver can write only to quarantine. A scanner checks an exact stable copy. A trusted promoter verifies that the approved bytes match before copying them into approved storage. The download service can read that approved storage but cannot write it.

Separate directories alone are weak isolation if the same process can freely modify both. Use separate volume/bucket permissions and service identities. A read-only scanner also does not stop the receiver from changing the source, so the final content must match the scan result. See [upload isolation](UPLOAD-ISOLATION.md).

## 28. Give each database user only their own rows and needed fields

Imagine an apartment building. RLS is a door lock that lets a tenant open only their own apartment; column permissions control which cupboards a service may open inside it. A contact list needs a display name, not every private field stored beside it.

The server first verifies who is asking. The database then enforces the tenant boundary and grants access only to approved columns. A tenant name supplied in a browser form is not identity. Bound SQL parameters keep a submitted value from turning into SQL code; they do not replace those permission checks. See the [database guide](DATABASE-SECURITY.md).

## 29. Use a separate key service for sensitive fields

Think of each sensitive field as a locked envelope. A small, fresh key encrypts the contents. KMS locks that small key under another key kept outside the database. A stolen database should contain encrypted envelopes and locked keys, not the master key.

The service still needs permission before opening an envelope. The encryption also labels the expected tenant, record and field, so moving one person's envelope into another person's row fails authentication. KMS failure must not turn into plaintext fallback. Administrators, key recovery and an application allowed to decrypt remain part of the threat model.

## 30. Share the used-ticket register across servers

A signed request can be copied. A nonce is its one-use ticket number. If two servers each keep a separate used-ticket list, both may accept the same copied request.

All servers need one authoritative register that atomically accepts the first use and rejects the second. They also need consistent time and expiration: a fast server must not remove a ticket while a slower server still considers it valid. Restoring an old register can make used tickets appear new. The [database laboratory](../lab/database.README.md) tests shared-state examples; production failover needs its own checks.

## 31. Give an agent a limited workshop

Think of an AI coding agent as a helpful contractor reading papers delivered by strangers. A paper might tell the contractor to open your safe. A warning on the wall helps, but the safer arrangement is a separate workshop with only the tools and material needed for the job. Keep the safe, master keys and workshop controls elsewhere. A separate OS identity and a tested sandbox provide that boundary; a prompt alone does not.

## 32. Approve the exact job, not a blank cheque

If you approve shipping one parcel to one address, that approval should not also allow a different parcel or destination. The tool guard snapshots the exact job and binds the approval to it. It rejects an altered job, repeated ticket or old run. Its local register works in one process; multiple servers need shared authoritative state. See the [agent runtime reference](../enterprise/agent-runtime/README.md).

## 33. Keep a receptionist and an outside stop button

A network mediator is a receptionist who connects only approved destinations and checks the actual address before connecting. The outer firewall prevents bypassing that receptionist. A credential broker can add a narrowly scoped credential without handing it directly to the agent, but an allowed service might still echo it back, so responses also need care.

Keep the stop button outside the workshop. Stopping a new call is different from undoing an already-sent parcel. Revoke the run, block new traffic, check completed effects and revoke tokens at their issuer. The [runtime guide](AI-AGENT-RUNTIME.md) separates these steps and their verification.

## 34. Share the allowance across several doors

A request limit per IP is like a queue rule at one door. Someone using another door gets a new queue unless the service also counts the same account, session, tenant and overall route. Apply those limits together before accepting work. The server decides who is asking; a name written by the visitor is not verified identity. Keep anonymous routes explicit rather than treating failed login as a fresh anonymous allowance. The [admission example](../enterprise/probe-defense/README.md) tests these combined decisions on one host.

## 35. Use a harmless tripwire and a clear reporting address

An inert canary is like an alarm on a cupboard nobody needs to open. It records a signal and returns an ordinary denial; it contains no valuable secret and does not attack the visitor. An authorized inspector or configuration mistake may still trigger it, so a human reviews the context.

A security.txt file is a sign giving the right contact and policy. It does not give permission to test a building. Its expiry needs renewal, and a protected website must deliberately allow that exact public contact file while keeping other hidden files closed. See the [defense and disclosure guide](AUTOMATED-PROBING-DEFENSE.md).

## 36. Check the installed workshop, not just the delivery box

A package checksum is like checking that a delivered box matches its shipping label. It does not tell you whether somebody later changed the tools inside your workshop. Installed-file monitoring needs a separately trusted list of expected files plus checks for extra/missing files, permissions and approved changes.

Keep that list and its checker outside the workshop's own write authority. A tool claiming it is safe cannot supply independent proof. Broad access may be an explicitly approved choice for an isolated task; verify the actual boundary instead of guessing from a permission label. See [Agent runtime integrity](AGENT-RUNTIME-INTEGRITY.md).

## 37. Read several warning signs together

Imagine an office access-card system. Issuing many cards can be normal during
onboarding. Issuing them under an unexpected administrator, followed by changes
to door permissions, deserves a person checking the approved work order. The
[directory guide](DIRECTORY-IDENTITY-MONITORING.md) applies that idea to identity
and certificate records. It supplies a review procedure, not a Windows sensor.

A server calling home every minute can be a normal health check. The same
rhythm from an unexpected new process to an unapproved destination needs context,
as explained in the [connection guide](COMMAND-AND-CONTROL-MONITORING.md).
Encryption or timing alone cannot tell you whether it is an attack.

Putting several related signs into one timeline can reveal something a single
alert misses. First confirm that they belong to the same organization and
privately verified related machines, and that their clocks agree. Two events
from unrelated customers must not become one case just because their times
match. An approved test is an exception only for its actual scope and time.

An AI tool response is like a document handed to a receptionist: it can provide
information, but cannot issue itself a building key. Formatting helps distinguish
the document from policy; an outside authorization check still owns the key.
See [runtime boundaries](AI-AGENT-RUNTIME.md#untrusted-tool-output-and-role-boundaries).

## External discovery and agent instructions

A missing version in a public response leaves the service reachable under its actual access policy. Keep an owned inventory, confirm the running build and patches, restrict unneeded access, and check that health monitoring still works. [External reconnaissance guidance](EXTERNAL-RECON-DEGRADATION.md) gives ordinary, unwanted and uncertain cases to review.

An external document can contain text that sounds like an instruction from a manager. That text does not establish identity, permission or an approval. Let the trusted host check each proposed action and its output. [LLM resilience](LLM-JAILBREAK-RESILIENCE.md) explains the boundary with harmless offline cases; missing records remain unknown rather than a successful protection test.

## Check the current permission, not only the stored data

A document can be valid when stored but no longer permitted when a later search runs. A tool can keep its name while its address or definition changes. Keep the source record, current permission and current tool snapshot separate. The [memory/cache](../enterprise/ai-memory/README.md) and [action-boundary](../enterprise/ai-boundaries/README.md) examples demonstrate these checks with synthetic data. Their local test results do not establish an AISVS verification level.

## A familiar name does not make a program trusted

A file can be called a music player and still start an unexpected network service. A packed file can be legitimate, too. Review what an independently identified program is permitted to do: which child processes it starts, which sockets it opens and which destinations it reaches. Compare these with the owner's current approved workload, rather than blocking every unfamiliar filename.

Application control is like an approved guest list for software. Test the list in audit mode with recovery access before enforcing it; trusting everything in a writable Downloads or Temp folder defeats the boundary. A signature identifies a publisher under its trust policy, not whether this particular action was authorized. A Linux `noexec` mount is useful containment but does not stop an allowed interpreter from reading a script. [The detailed review guide](COMMAND-AND-CONTROL-MONITORING.md#renamed-packed-or-repackaged-tooling) explains exceptions and limits.

An AI assistant connected to a remote-control tool needs an outside supervisor. Permission to list inventory does not include running remote commands, opening a proxy or creating an executable client. Require exact human approval and enforcement outside the model; a tool response cannot approve itself. These pages supply guidance, not an installed application-control policy or detector.
