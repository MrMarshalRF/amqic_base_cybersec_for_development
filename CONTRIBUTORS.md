# Contributors and review acknowledgements

- **Aleksei Musienko** — project developer and maintainer; copyright holder: amqic.ai.
- **[OpenAI Codex](https://openai.com/codex/)** — AI-assisted implementation, documentation, tests and review under the maintainer's direction.
- **[DarkOnTheWeb](https://github.com/DarkOnTheWeb)** ([LinkedIn](https://www.linkedin.com/in/javid-h-8ab4821ab/)) — external review of v1.9.5, concrete security findings and regression feedback. The [follow-up](docs/INDEPENDENT-REVIEW.md) records scope and resulting changes.
- **Orvar Odd** — cybersecurity feedback; [Telegram group](https://t.me/b0ster).

Review credit records the contribution described here. It does not imply certification, endorsement of every module, repository write access or authorship of commits created by somebody else. GitHub's automatic contributor graph follows actual eligible commit authorship; this acknowledgement preserves external review contributions as well.

## External review contribution to v1.10.0

DarkOnTheWeb supplied the review and fixture-based findings behind the follow-up on pre-CAPTCHA credential disclosure, account-targeted lockout, optional session context and password/archive KDF profiles. The maintainer and Codex implemented and tested the resulting changes. Co-author attribution for this review contribution recognizes those findings and reproductions; it does not imply that the reviewer implemented every fix or audited enterprise and laboratory code in detail. See the [review scope and follow-up](docs/INDEPENDENT-REVIEW.md).
