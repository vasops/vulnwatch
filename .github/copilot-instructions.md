# Review instructions

vulnwatch reports new security advisories for the software an operator runs.
It reads advisory sources, matches findings against a declared stack, triages
them with Claude or rules, and sends them to Slack, Teams, a webhook,
PagerDuty, stdout, JSON or HTML. State lives in SQLite.

## Scope of a review

Review only the lines this pull request changes, and the code they directly
affect. Do not report pre-existing code that the diff merely moves, renames
or sits next to. If a problem is real but older than the pull request, it
belongs in an issue, not in this review.

Do not report what the tooling already enforces. `make lint` runs `go vet`
and golangci-lint with `gosec`, `errorlint`, `bodyclose`, `noctx`, `unparam`,
`gocritic`, `misspell`, `unconvert`, `staticcheck`, `errcheck` and `unused`,
plus `depguard` and `forbidigo`. `make test` runs the suite under `-race`.
CI runs both on every pull request, as well as govulncheck, capslock,
actionlint, Trivy and the Helm chart checks.

## What matters most here

This is a vulnerability scanner, so **silent degradation is the worst
failure mode**: a run that reports fewer findings but still looks successful
is worse than a run that fails loudly. When a source, enricher or cache
cannot do its job, the run must warn or fail, never quietly return less.
Flag any new path that swallows an error, returns an empty result on
failure, or serves stale data without saying so.

**Credentials must not reach logs or errors.** Webhook URLs authenticate by
their path alone (`/services/T.../B.../<token>`), tokens travel in headers,
and PagerDuty's routing key travels in the body. `internal/httpx` carries
`RedactURL` for ordinary URLs and `RedactSecretURL` for URLs that are
themselves the credential; transport errors carry the URL they dialled, so
they need redaction as much as a status does.

**Delivery is at-least-once.** Outputs are attempted even when another
failed, and state is written only after every output succeeded, so a failed
run repeats rather than loses findings. Changes that write state earlier, or
abort the remaining outputs, break that.

## House conventions, so they are not reported as problems

- `errors.Join` over collected errors is the established pattern for
  partial failures: `cvelist`, `redhat`, `epss` and the four sinks that post
  over HTTP all use it.
- A source whose `Fetch` can return partial results returns them along with
  its error; the pipeline records the failure, marks the product failed and
  keeps what arrived. Sources that load once per run have nothing partial to
  return and correctly return `nil`.
- Comments explain why, a constraint from outside the file, or a workaround.
  They do not restate the code. Density matches the surrounding file.
- Tests are named for the behaviour they pin, not the function they call.
- Go version: see the `go` directive in `go.mod`. It is well past 1.22, so
  loop variables are per-iteration and taking the address of a `range`
  variable is safe. Do not report it.

## Pull requests

One change per pull request, with a test for it. Commit subjects are
single-line Conventional Commits with the changed folder as the scope and a
capitalized description, for example
`fix(internal/match): Treat a partial version without wildcard as a release line`.

After editing `defaults/*.yaml` run `make chart-sync`; after an output
change refresh the golden files with `go test ./internal/output/... -update`;
after touching `.github/workflows/` run `make actionlint`. A new capability
in the binary fails `make capslock` and has to be justified and rebaselined.

Never put real inventories, host names, tokens or customer names into tests,
examples or docs. Use `example.com`, `acme` and invented versions.
