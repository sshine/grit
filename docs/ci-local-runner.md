# Local CI runner recipe

This is a worked recipe for running a Grit CI job on a local machine instead
of a Kubernetes Job. It was validated against `https://grit.shine.town`.

## Prerequisites

- A stored OIDC login for the Grit server. If you do not have one yet, run
  `grit --server https://grit.shine.town login` with the instance's issuer and
  client ID.
- The `runner:manage` action on the target organisation.
- Podman available on the machine that runs the local runner.
- A repository workflow in `.grit/workflows/<workflow>.yaml` whose job uses
  `runs-on: <label>`.
- A matching `[[runner]]` definition on the server in
  `_root/_config/config.toml`. On `https://grit.shine.town`, the
  `ubuntu-latest` label uses the `node:24-bookworm` image.

Local runners need Grit 0.1.49 or newer when workflow steps use actions such as
`actions/checkout` or `actions/echo`: action-token exchange is proxied through
the public Grit server instead of the cluster-internal Whittle URL.

## Start the local runner

Confirm the stored login and register the runner:

```sh
grit --server https://grit.shine.town whoami
grit --server https://grit.shine.town ci runner start \
  --name local-validation \
  --label ubuntu-latest \
  --cpu 8 \
  --background
grit --server https://grit.shine.town ci runner status --name local-validation
```

`--label` must match the `runs-on` label in the workflow and the server's
`[[runner]]` definition. `--background` detaches the runner, writes its state
and log under `$GRIT_RUNNER_STATE_DIR`, `$XDG_STATE_HOME/grit/runners` or
`$HOME/.local/state/grit/runners`, and prints the log and stop commands.

## Dispatch a job

Run a workflow from a repository that contains it:

```sh
grit --server https://grit.shine.town ci run \
  --org grit \
  --repo local-runner-validation \
  --workflow validate.yaml
```

The worked example is the `grit/local-runner-validation` repository at commit
`007bfcf` with `.grit/workflows/validate.yaml` (`runs-on: ubuntu-latest`,
`actions/checkout@v4`, a shell proof step and `actions/echo@v1`).

## Inspect the run

```sh
grit --server https://grit.shine.town ci view \
  --org grit --repo local-runner-validation <run-id>
grit --server https://grit.shine.town ci logs \
  --org grit --repo local-runner-validation <run-id>
grit --server https://grit.shine.town ci wait \
  --org grit --repo local-runner-validation <run-id> --follow-logs
```

A successful local run has a non-null `runner_id`, `k8s_job_name: null`, and no
matching Kubernetes Job. While a step is running, the container is visible
locally:

```sh
podman ps -a --format '{{.ID}} {{.Image}} {{.Names}} {{.Status}}'
```

To confirm the server claimed the job for the local runner, inspect the Grit
server logs. From the cluster devshell:

```sh
kubectl -n grit logs deploy/grit -c grit --since=15m
```

## Stop and clean up

```sh
grit --server https://grit.shine.town ci runner stop --name local-validation
```

The runner removes its Podman containers and temporary checkout when the job
finishes. Check `podman ps -a` if a run was interrupted.
