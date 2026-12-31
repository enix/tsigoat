---
name: deps
description: Run a dependency round of tsigoat - inventory every pending update (Go modules, pinned images and tools, Dagger, GitHub Actions, the release packages, the Nix inputs) and every open advisory, land the compatible updates in one pull request with a commit per Renovate group, set apart those that need a decision, and check that nothing is left. Use when asked to update or review the dependencies, before every release or release candidate, to handle a Dependabot, Trivy, govulncheck or Scorecard finding, or when a security check fails on an advisory. For a request of inventory alone, stop before any change.
---

# Run a dependency round

A round starts from a commit of `main`, lists all that is pending, lands what
is compatible, and ends when a new run of Renovate finds nothing else than
what was set apart. `renovate.json5` is the inventory of the write sites: its
custom managers name those that the managers of Renovate do not read, and its
package rules the groups that move together.

Dispatching a workflow, pushing, merging, closing a pull request and
dismissing an alert each need the agreement of the user, given for the round
or for the step.

## 1. Inventory

Work from a clean checkout of `origin/main`, and note its commit. Simulate a
run of Renovate on it, whatever its schedule, then check the run:

```sh
gh workflow run renovate.yaml --ref main -f dryRun=full -f ignoreSchedule=true
gh run watch <id> --exit-status
task renovate:report -- <id>
```

The report lists the branches that Renovate would build, its open pull
requests, the Dependabot alerts and the Dependency Dashboard. It fails when
the inventory is not whole, on a run that is green all the same: Renovate gave
up because `main` moved, a lookup failed, a lock file could not be written.
Find the reason, and run it again, before relying on the list.

Without the right to dispatch, `task renovate:plan` lists the updates of the
working tree, and fails on a failed lookup too; it builds no branch, and
writes no lock file. It counts against the anonymous limit of Docker Hub,
which a second plan in a row can reach, unless `DOCKERHUB_USERNAME` and
`DOCKERHUB_TOKEN` are set.

Add what Renovate does not list:

- the indirect requirements of the Go modules: `go list -m -u all`, in the
  main module and in `dagger/`;
- the alerts: Trivy and govulncheck in the CI skip `dagger/`, and Trivy skips
  the medium, low and unfixed findings, so that a green check says less than
  the list of Dependabot;
- what floats, with nothing to move: the CRD catalog of kubeconform
  (`dagger/helm.go`), and Syft, ORAS and Buildx in `release.yaml`.

Note for each group its versions, its write sites, its pull request, and
whether it lands, waits for a decision, or stays pinned. For an inventory
alone, report that and stop.

## 2. Set the decisions apart

An update stays out of the round when it changes the format of a file, raises
a minimum version (the `go` line of `go.mod`, the oldest PowerDNS), drops
something that tsigoat documents, or fails its checks for a reason that is not
trivial. Give the user what it costs to take it and to wait, and a
recommendation; leave its pull request open. A migration that they accept has
a pull request of its own, before the round.

Read the notes of every major version, and of the tools that the tests drive,
such as lego, certbot, cert-manager and PowerDNS: a renamed option only shows
when its test runs.

## 3. Apply the updates

On a new branch, `task renovate:plan`, then `task renovate:patch -- <group>`
writes a group in the files that Renovate edits by text: the images and tools
of `dagger/base.go`, the actions, the Taskfile, the Dockerfiles. It lists what
it skipped. Do the rest by hand:

- Go modules: `task go:upgrade`. The `toolchain` of `go.mod` and the golang
  image of `dagger/base.go` move together: `task check:toolchain`. In
  `dagger/`, `go get` then `task check:tidy`; the dependencies that the
  bindings bring move with the Dagger SDK, and the generation keeps a higher
  version.
- Images: the tag, and the digest of its multi-platform index, `skopeo
  inspect --raw docker://<image>:<tag> | sha256sum`.
- GitHub Actions: the commit of their tag, with the tag in a comment, `gh api
  repos/<owner>/<repo>/commits/<tag> --jq .sha`. The inputs that install a
  tool, such as the `version` of goreleaser-action and setup-helm,
  `renovate-version` and `cosign-release`, move with the group of that tool.
- The GoReleaser of `flake.nix` comes with the hashes of its four archives,
  which Renovate does not compute: take them from the `checksums.txt` of the
  release, once `cosign verify-blob` checked its signature, with the identity
  of the release workflow of GoReleaser on its tag.
- Dagger: `engineVersion` of `dagger-module.toml` and the Go SDK of
  `dagger.toml`, then `task dagger:generate`, whose lock and bindings are
  committed, and `task check:fmt:dagger`. A second generation must change
  nothing, and `dagger/go.mod` hold no `replace`.
- `.github/release`: write the lockfile anew, `rm package-lock.json && npm
  install --package-lock-only --ignore-scripts`, with the Node of
  `.node-version` (its image in `dagger/base.go`): on an existing lockfile,
  `npm install` keeps the transitive packages where they are, and can leave a
  plugin out. Then `npm ci --ignore-scripts`, `npm audit` and `task
  test:release`. Node moves in `.node-version` and in `dagger/base.go`.
- `flake.lock`: `task nix:update`.

After an edit of `dagger/`, run `task dagger:generate`: the bindings hold the
place of each function.

## 4. Verify and land

Commit each group apart, with the title that Renovate would give it, `deps:
update <group or package> to <version>`, or `security:` when the update fixes
a vulnerability; the body tells what moved and how it was checked.

Run the checks of the `verify` skill on the whole branch, and those that
neither `task check` nor a pull request runs:

| Update | Check |
| --- | --- |
| `k3sImage`, `kubectlImage`, `certManagerChart` | `task test:acceptance` |
| `gremlinsModule` | `task test:mutation` |
| `flake.nix`, `flake.lock` | `nix develop --command goreleaser --version` |

Open one pull request for the round: its body gives the groups, the pull
requests of Renovate that they replace, the checks, and what was set apart.
Merge it with a rebase, which keeps a commit per group for the notes of the
release, once every check passed on its last commit.

## 5. Close the round

1. Dispatch a run that is not a simulation: it builds what is left, closes
   its obsolete pull requests and refreshes the dashboard. A merge starts
   none.

   ```sh
   gh workflow run renovate.yaml --ref main -f ignoreSchedule=true
   task renovate:report -- <id>
   ```

2. The report must pass, and list nothing but the updates set apart and those
   published since. Compare a pull request that is still open with what
   landed, version and digest: one that moved on in the meantime stays open.
   Close by hand only what the round covers, with a comment that names the
   commit: `gh pr close <n> --delete-branch --comment "Superseded: the update
   landed on main in <sha>."`
3. An alert that stays open is a finding to triage. One that closed by itself
   may only have left the dependency graph: check that the version moved.
4. Correct this skill where the round proved it wrong.
5. Report the commit, the run, the outcome of each group, the checks, and the
   decisions that wait, with the update that each one holds back.

## Triage a vulnerability finding

The findings come from the Dependabot alerts (`gh api
'repos/enix/tsigoat/dependabot/alerts?state=open'`), from `task
security:vuln-deps` (Trivy), from `task security:govulncheck`, and from the
Vulnerabilities check of Scorecard, among the code scanning alerts.
govulncheck reports the vulnerable code that tsigoat can reach; Scorecard
reports every vulnerable version in its manifests, `dagger/go.mod` included,
which only the CI runs.

1. Find every copy of the package and what loads it. In an npm lockfile,
   `jq '.packages | to_entries[] | select(.key | test("(^|/)<name>$"))'`
   lists them, and `inBundle` marks a copy that another package bundles,
   which moves with that package alone.
2. Take a fixed version, or raise the copy with `overrides` in
   `.github/release/package.json`.
3. Without a fixed version that fits, replace or remove the package that
   brings it.
4. When neither can be done, give the user the impact and the options.
   Dismissing an alert or adding an entry to `.trivyignore` accepts the
   finding for good: do neither without their decision, and write its reason
   beside the entry, or in the dismissal. An entry fixes nothing: commit it as
   `ci:`, which makes no release.

Check a fix against a fresh Trivy database, since the cache volume of the
Dagger pipelines keeps its database until it expires: run the Trivy image of
`dagger/base.go` on the repository with an empty cache.
