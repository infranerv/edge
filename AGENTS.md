# InfraNerv Edge Engineering Instructions

## Project scope

InfraNerv Edge is the open-source, customer-side runtime
for scoped observation, behavioral evidence, and
independently verifiable operational records.

Implement only the explicitly approved engineering task.

## Engineering principles

- Inspect existing code before making changes.
- Preserve compatible implementations.
- Prefer small, reviewable, testable changes.
- Verify actual APIs and dependency compatibility.
- Do not invent functionality or test results.
- Do not implement unrelated future features.
- Preserve existing uncommitted changes.
- Obtain approval before changing public contracts,
  dependencies, schemas, permissions or architecture.

## Systems and kernel safety

- Treat kernel support as capability-based.
- Do not assume that verifier admission proves correctness.
- Distinguish attempted operations from successful outcomes.
- Distinguish observed facts from inferred relationships.
- Report capture loss and incomplete coverage explicitly.
- Preserve least-privilege execution.
- Do not allow monitored workloads to inherit sensor privileges.
- Bound memory, queues, maps, disk usage and processing.
- Preserve passive observation fail-open behavior.
- Never silently weaken an active mandatory security policy.
- Do not run sudo or privileged tests without authorization.

## Privacy and trust

- Minimize sensitive data before persistence.
- Never collect or disclose raw secret values.
- No hidden telemetry or unauthorized network requests.
- Preserve independently verifiable evidence.
- Preserve offline local functionality.
- Never introduce private package dependencies.
- Never copy confidential specifications, private code,
  customer evidence or proprietary research into this repository.

## Testing and release

- Include positive and negative acceptance tests.
- Report actual commands, results, failures and skipped tests.
- Do not modify tests merely to conceal failures.
- Do not claim platform support without qualification.
- Do not claim a feature is complete without evidence.
- Never autonomously commit, push, merge, tag,
  sign, publish or deploy.
- Obtain explicit approval for destructive operations.

## Required completion report

1. Approved task ID and scope.
2. Repository, branch and baseline commit.
3. Existing implementation inspected.
4. Files changed and reasons.
5. Actual test commands and results.
6. Security and compatibility implications.
7. Remaining limitations and blockers.
8. Recovery or rollback requirements.

Stop when the approved scope is complete.
Wait for human review before starting another task.
