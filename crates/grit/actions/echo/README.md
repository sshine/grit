# Echo

A small built-in composite action that prints a message and exposes it as an output. It doubles as a minimal example of the composite action format: typed inputs, step output files and nested shell execution.

## Inputs

| Input | Type | Default | Description |
|---|---|---|---|
| `message` | string | required | Message to print. |
| `uppercase` | boolean | `false` | Uppercase the message before printing and outputting it. |

## Outputs

| Output | Description |
|---|---|
| `message` | The message that was printed. |

## Implementation

The action runs a single `sh` step. It writes `message=<value>` to `GRIT_OUTPUT` (also exported as `GITHUB_OUTPUT`), which becomes `steps.print.outputs.message`.

## Example

```yaml
steps:
  - uses: actions/echo@v1
    id: greet
    with:
      message: hello from Grit
      uppercase: true
  - run: echo "Output was ${{ steps.greet.outputs.message }}"
```
