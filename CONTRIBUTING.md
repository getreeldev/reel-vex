# Contributing to reel-vex

Thanks for helping. reel-vex is most useful when it covers more vendors and answers them correctly, so the contributions that help most are:

- **A new CSAF provider.** Usually one `type: csaf` entry in `config.yaml` with its `provider-metadata.json` URL.
- **A new OVAL source.** A parser in the sibling [`oval-to-vex`](https://github.com/getreeldev/oval-to-vex) library plus a small adapter here.
- **A new identifier-translation file**, such as a vendor's repository-to-CPE mapping.
- **A wrong answer.** A query whose result disagrees with what the vendor published. Please include the query and a link to the vendor document.

For a new feed format or a larger change, open an issue first so we can agree on where the code should live.

## Before you open a pull request

```bash
go vet ./... && go vet -tags integration ./...
gofmt -l .            # prints nothing when the code is formatted
go test -count=1 ./...
```

The Postgres suites need a throwaway database; see [Tests](./README.md#tests). CI runs them on every push, so you can also push and let CI decide.

## Rules a change has to respect

- **reel-vex mirrors vendors.** It serves whatever status the vendor stated, `affected` and `under_investigation` included. A change never filters statements down to `not_affected`.
- **The acceptance suite decides what a correct answer is.** `test/acceptance` ingests trimmed real vendor documents and checks the exact answer to each query; every expected row cites where the vendor document says it. An expectation changes only with vendor evidence, never to match new output.
- **A user-visible change gets a line in [`CHANGELOG.md`](./CHANGELOG.md)** under `## [Unreleased]`, in the section it belongs to (Upgrade notes, Added, Changed, Removed, Fixed, Security). Mark a breaking change with `**Breaking:**`. Write it short: a bold lead saying what changed for the reader, then a sentence or two on what they see or must do. Leave the mechanism to `docs/`.
- **`docs/*.md` is published as written** at [getreel.dev/docs/vex](https://getreel.dev/docs/vex) once it reaches `main`. Open each doc with a `# ` title and a one-paragraph lead; `go test ./test/docs/` checks that, every link and `#anchor`, and that no private address, home directory or personal email is in the text.
- **A compatibility claim names the scanner and version it was checked with.**

## Reporting a security issue

Please don't open a public issue. See [`SECURITY.md`](./SECURITY.md).
