# mistsign skills for AI agents

Instructions that let a coding agent add mistsign signing, verification or agreements to a project
and check the result. Each directory is one skill in the [Agent Skills](https://agentskills.io)
format: a `SKILL.md` with `name` and `description` front matter.

| Skill | Use it when |
| --- | --- |
| [mistsign](mistsign/SKILL.md) | Signing or verifying files and data, checking delegations, revocations or allowed signers, verifying timestamps, or collecting multi-party approvals |

To install, copy the skill directory into the directory your agent reads skills from, for example
`.claude/skills/` (Claude Code) or `.agents/skills/` in your project. The skill also ships in the npm
package at `node_modules/@tik-choco/mistsign/skills/`, matching the installed version.

The skill follows the [README](../README.md); if they disagree, the README wins. `npm test` checks
that the APIs, entry points and links named in the skill and in [llms.txt](../llms.txt) exist in this
version. llms.txt is the single-file summary for agents that do not load skills.
