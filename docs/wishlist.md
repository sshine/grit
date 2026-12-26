# Rule wishlist

Grit's rules feature (`rule` entities with `targets`, managed with
`rule:manage`) is deliberately small at first. This wishlist records deferred
rule kinds and requirements, with implementation notes from the Enroute
investigation. Terminology follows [`domain-model.md`](domain-model.md): each
named object is a **rule**, it applies to refs via **targets**, and the action
to manage rules is `rule:manage`.

## Require linear history

Reject pushes to targeted refs that introduce merge commits.

- Enroute's `pre_receive_mode = objects` is already enabled, so Grit can inspect
  the pushed objects during `pre_receive`.
- Enroute `ListCommits` exposes all `parent_commit_ids`, but currently walks
  first parents only. Detecting a merge commit reliably needs a full commit-graph
  walk or an Enroute range/multi-parent extension.
- The check must inspect merge commits in the **newly pushed range** only, not
  pre-existing history, and allow deletes/non-target updates according to the
  rule's targets.

## Require merge queue

Requires a pull-request/merge-queue feature that Grit does not have yet.

- Enroute's merge-queue pattern is an application-owned queue using
  `UpdateRefs` compare-and-swap plus `IsAncestor` to verify the queued tip is
  based on the current target ref.
- `UpdateRefs` bypasses `pre_receive`, so the application (Grit) must own queue
  ordering, validation and CAS retries; a rule cannot rely on hooks alone.
- This is out of scope until pull requests and a merge queue exist.

## Require signed commits

Reject pushes containing commits without a verified signature.

- Enroute does not currently parse, expose or verify Git commit signatures.
- Implementing this needs an Enroute extension (or a Grit-side parser over
  exposed commit objects) plus a model for accepted keys/signers and whether
  verification failures are diagnostics or rejects.

## Out of current feature set

These GitHub-like requirements depend on features Grit does not currently have.
They remain future rule candidates once the underlying features exist:

- **Pull request before merging** — needs pull requests (not a Grit feature;
  currently out of scope).
- **Copilot review** — needs pull requests, reviews and an external review
  integration.
- **Deployments to succeed** — needs deployments/environments tracking.
- **Status checks** — needs CI integrations/commit status APIs.
- **Code scanning**, **code quality** and **minimum coverage** — need scan/CI
  results and coverage data attached to commits.
- **Merge queue** — see above.

## Deliberately deferred policy features

- **Bypass lists** — deliberately not implemented now. Any future bypass must be
  explicit policy data (subjects, actions and ref patterns) rather than an
  implicit admin/owner exception, consistent with the RBAC model.
- **Configurable branch protection** — broader per-branch protection settings
  are future work; start with small, composable rule kinds and targets rather
  than a large protection schema.
