# Notes for coding agents

tsigoat is an RFC 2136 (DNS UPDATE) to provider-API proxy, authenticated with
TSIG (RFC 8945). The founding use case is ACME DNS-01 for cert-manager: the
client holds a TSIG key restricted to `_acme-challenge` records, never the
PowerDNS API key.

## State of the code

Open: live tests of the hosted providers with real zones (`task test:live`),
which settle what their simulators assume. `docs/audit/` holds the external
audits and the answers to their findings.

## Architecture

```text
cmd/tsigoat/           thin cobra commands: serve, check-config, version
internal/config/       strict YAML, canonical names, readable validation errors
internal/app/          wiring: config → keyring, policy, backends, zones → server
internal/dnsserver/    UDP/TCP listeners, accept func, response signing, shutdown
internal/update/       pure RFC 2136 engine: parse, prerequisites, apply → changes
internal/zone/         in-memory working set of a zone: lazy reads, mutations, diff
internal/auth/         TSIG keyring (one key = one algorithm), update policy
internal/backend/      Backend interface: Lookup(name) and atomic Apply(changes)
internal/backend/powerdns/  in-house HTTP client, generic presentation-format conversion
internal/backend/memory/    in-memory backend for tests and dry runs
internal/backend/rfc2136/   relay to a name server that implements RFC 2136, signed with tsigoat's key
internal/backend/webhook/   relay to an HTTP endpoint: one signed JSON POST per update
internal/backend/httpclient/  HTTP clients of the backends: CA bundle, no redirect by default
internal/backend/hosted/    shared by the hosted providers: RRsets from records, Diff, Limits, API client
internal/backend/cloudflare/, ovh/, scaleway/  hosted providers, each with a simulated API (*test)
internal/backend/backendtest/  conformance suite of the backends (memory, PowerDNS, simulations, live)
internal/metrics/      Prometheus collectors: responses, TSIG failures, backend calls
internal/admin/        administration HTTP server: /healthz, /readyz, /metrics
chart/                 Helm chart; README.md and values.schema.json generated; dashboards/: the Grafana dashboard
build/                 Dockerfiles; package/: systemd unit, sysusers and scripts of the deb and rpm packages
```

- The engine computes the changes of each RRset on an in-memory view: `Remove`
  and `Add` of the records lost and gained when its TTL stays, `Replace` when
  it changes; the backend applies them in one atomic call (one PowerDNS
  PATCH). `Add`/`Remove` apply to the records as they stand (PowerDNS EXTEND
  and PRUNE, since 4.9.12 and 5.0.2; record creations and deletions at the
  hosted providers), so that concurrent instances keep each other's records.
- One mutex per zone serialises updates in the process; several instances may
  run: TTL changes, prerequisites and CNAME transitions are only serialised
  within one (`docs/operations.md#several-instances`, an assumed choice);
  client affinity keeps them between the updates of one client alone, and
  an older PowerDNS (no EXTEND/PRUNE) needs a single instance. `Recreate`
  keeps a single replica alone during rollouts only: a pod deleted or
  evicted serves for its shutdown delay (5 s in the chart, while `/readyz`
  answers 503), then finishes its updates (26 s at most), beside its
  replacement.
- A zone on an `rfc2136` or `webhook` backend skips the engine: once the
  policy allows an update, `backend.Relay` sends it whole to the name server or
  the endpoint, which applies it; no zone lock in the server (the webhook
  relay serializes per zone itself), `Check` for `check-config --backends`,
  `*backend.RejectionError` to turn an update down (webhook: prerequisites,
  delete of the whole apex; it drops SOA and apex NS deletions, fakes the
  SOA). A failure after the update left (timeout, broken connection, an
  answer of the name server that does not verify: unsigned, NOTAUTH, a TSIG
  error, since miekg/dns verifies no NOTAUTH; a 5xx of the webhook
  endpoint, which answers 4xx only when it applied nothing) is a
  `backend.IndeterminateError`. Webhook
  requests carry a random `id`, which the example uses to refuse replays. The server's NOERROR, prerequisite failures,
  FORMERR and NOTZONE pass through; anything else is an error, SERVFAIL for
  the client. miekg/dns decodes RDATA-less records into typed empty structs
  that would re-encode with RDATA: the relay rewrites them (`withoutRDATA`).
- The hosted providers (Cloudflare, OVHcloud, Scaleway) store records with
  identifiers: their backends read the records of the touched names again in
  Apply, and `hosted.Diff` turns each RRset change into deletions, creations
  and TTL changes. `hosted.Limits` turns down, with a `RejectionError`, what a
  provider would not keep intact (types, TXT contents, SOA and apex NS,
  locked records such as Cloudflare's proxied ones); a provider error is
  SERVFAIL. Cloudflare and Scaleway write in one request; OVHcloud writes one
  record at a time and refreshes once, and after a failure takes back what its
  journal holds (records created, by identifier, deleted, retimed), never
  what another writer may have done. A write whose outcome stays unknown
  returns a `backend.IndeterminateError` (metrics result `indeterminate`). Backends with a
  minimum TTL implement `backend.TTLFloor`, and the server raises lower TTLs
  in the view before it computes the changes (`View.RaiseTTLs`, `ttl_raised`
  in the update log), so that an addition stays an `Add`. Records read from a provider are made
  canonical (wire round trip) so that they compare with the records of an
  update. In-house HTTP clients only, no provider SDK and no libdns
  (decision D12).
- Names are canonicalised (lowercase FQDN) at the edge.
- miekg/dns v1 stays, confined to the DNS-facing packages (depguard checks it).
- Logging is `log/slog`.
- TSIG keys declare their algorithm, `hmac-sha256` by default; `hmac-sha1` and
  `hmac-md5` are legacy opt-ins with startup warnings. A request signed with
  another algorithm than its key's gets BADKEY.
- Policy: the `keys` of a zone may update every RRset but the SOA; `policy`
  rules grant a key some names (`*` is one label, `**` one or more) and types;
  the SOA needs a rule that names it. Prerequisites are only allowed on names
  the key may update. Rules may bound what an update adds (`maxTTL`,
  `content: acme`, `maxRecords`); an `acme` rule compiles certificate names
  into `_acme-challenge` names, TXT, ACME challenge values, TTL ≤ 300, 10 per
  update.
  `auth.Policy.Authorize` checks a whole request, before the engine or the
  relay.
- Unsigned updates get REFUSED for unknown and forbidden zones alike; signed
  ones get NOTAUTH for unknown zones.
- Besides updates, the server answers the SOA queries of the zones it serves,
  signed or not, since lego and certbot find the zone of a name that way with
  unsigned queries; it answers NOTIMP to other queries.

## Build and test workflow

Everything goes through `Taskfile.yml` (`task --list`):

| Goal | Command | Notes |
| --- | --- | --- |
| All CI gates | `task check` | drift checks, lint, tests, security |
| Quick loop | `task check:quick` | fmt, golangci-lint, unit tests |
| Go lint | `task lint:go` | `dagger api call lint-go` (golangci-lint built against the project toolchain) |
| Unit tests | `task test:unit` | `dagger api call test` (gotestsum, `-race`, `-shuffle=on`, coverage) |
| E2E scenarios | `task test:e2e` | `dagger api call test-end-to-end --pdns-version=5.0`; `task test:e2e:dev` against `task dev` |
| Real clients | `task test:clients` | `dagger api call test-clients`: nsupdate in a container |
| ACME flow | `task test:acme` | `dagger api call test-acme`: lego and certbot get certificates from Pebble |
| BIND differential | `task test:differential` | `dagger api call test-differential`: the scenarios against BIND 9, intended divergences in `test/differential/divergences.yaml`; and through tsigoat relaying to BIND, with no divergence |
| Live providers | `task test:live` | `go test -tags live ./test/live/`: conformance suite and an ACME flow against the zones and credentials of `tmp/live.yaml` (`TSIGOAT_LIVE_CONFIG`); see `test/live/live.example.yaml` |
| Helm chart | `task test:helm` | `dagger api call test-helm`: `test/chart` (build tag `chart`) renders every example and fixture, then promtool and kubeconform; `task lint:helm` too |
| Packages | `task test:packages` | `dagger api call test-packages`: GoReleaser builds the deb and rpm packages (nfpm), installed, checked and removed on Debian and AlmaLinux |
| Release build | `task test:build` | `dagger api call test-build`: a GoReleaser snapshot of every platform (archives, checksums, the version the binary prints), both images of every platform from the Dockerfiles, those of the engine started on a minimal webhook configuration until they answer SOA and `/healthz` |
| Chart docs | `task doc:helm` | regenerates `chart/README.md` and `chart/values.schema.json`; `task check:helm-docs` fails when stale |
| Webhook example | `task test:webhook` | `dagger api call test-webhook-example`: nsupdate through tsigoat to `examples/webhook/webhook.py`, each authentication |
| cert-manager | `task test:acceptance` | `dagger api call test-acceptance`: the chart in k3s, cert-manager through it, inside Dagger; nightly |
| Mutation | `task test:mutation` | `dagger api call mutation`: gremlins on update, zone and auth; informational, nightly |
| Fuzzing | `task test:fuzz` | `dagger api call fuzz --fuzztime=1m`: every `Fuzz*` target; 10 minutes each in the nightly workflow |
| Security | `task security` | gitleaks, govulncheck, Trivy |
| Release configuration | `task test:release` | `dagger api call test-release`: semantic-release in dry runs on a history made for it (versions, sections of the notes), and the Slack announcement; the Tag a release workflow has a dry run too |
| Maintenance scripts | `task test:scripts` | the unit tests of `scripts/`, with the standard library of Python |
| Dependency updates | `task renovate:plan` | Renovate on the working tree: the updates by group; fails when a lookup did. `task renovate:patch -- GROUP` writes them, `task renovate:report -- RUN` checks a run of the workflow |
| Dev backend | `task dev` + `task dev:run` | PowerDNS on :8081 (API) and :5300 (DNS); tsigoat on 127.0.0.1:10053 |

Dagger specifics:

- Function names are kebab-cased by Dagger, digits included: `TestE2E` would
  become `test-e-2-e`, hence `TestEndToEnd`.
- The PowerDNS image runs as a non-root user that cannot bind port 53 inside
  Dagger: it listens on 5300.
- Dagger health checks are meaningless for UDP ports: always expose a TCP port
  too.
- Tests and clients run as containers bound to the services; nothing is
  published on the host.
- `dagger ... up --ports` only forwards TCP: from the host, query the dev
  PowerDNS with `dig +tcp`. tsigoat itself runs natively in the dev loop, so
  UDP clients reach it directly.
- `dagger-module.toml` holds the version of the engine and of the CLI,
  `dagger.toml` that of the Go SDK, and `dagger.lock` what they resolve to.
  After a change of one of them, or of the Go code of the module, run `task
  dagger:generate` and commit the lock and the bindings
  (`dagger/dagger.gen.go`, `dagger/internal/dagger/`) with it: they repeat the
  signatures, the comments and the line numbers of the functions, and the
  `Dagger module` workflow fails on stale ones.
- The CLI removes the engines of other Dagger versions when it starts its own,
  the one of another checkout at work included, unless
  `DAGGER_LEAVE_OLD_ENGINE=1` is set.

## Test scenarios

`test/scenario/scenarios/<group>/<name>.yaml` describe a zone, the requests
sent to tsigoat (prerequisites and updates in nsupdate syntax, SOA queries,
other opcodes) and the expected outcome. `test/scenario` loads them and holds
the runner, which drives a `Target`: tsigoat in front of a backend it can
reset and read. The scenarios run twice, one zone per scenario:

- in-process on the in-memory backend, in `internal/app` (plain `go test`,
  part of the unit tests), directly, through a relaying tsigoat, and on the
  simulated APIs of Cloudflare, OVHcloud and Scaleway, whose intended
  divergences are listed in `Divergences()` of each `*test` package;
- against a tsigoat binary and PowerDNS in `test/e2e` (build tag `e2e`).

`scenario.Config` renders the tsigoat configuration of both runs, the one
place to update when the configuration format changes. A scenario failing
because of a known defect carries `knownDefect: <id>`: its failure is reported
as skipped, and the suite fails when it starts passing, so the marker must be
removed with the fix.

## Helm chart

- `chart/values.yaml` drives both generated files: `# --` comments for
  helm-docs, `# @schema` blocks for helm-schema. Always give a `type` in a
  `# @schema` block (helm-schema drops the inferred one), and
  `properties: {}` on free-form objects with defaults (it would otherwise
  forbid their unknown nested keys).
- The schema of `config` comes from the types that decode the configuration
  file (`config.Schema`, printed by `internal/config/printschema`), which
  `task doc:helm` inserts into `values.schema.json`: a change of those types
  needs `task doc:helm`, and the schema refuses the fields that tsigoat does
  not know, as its decoder does.
- The release writes `image.digests` (tag → digest of the multi-platform
  image, checked on every registry) into the packaged chart, which pulls those
  tags by digest unless `image.pinDigest` is false; in the repository it is
  empty, and the chart pulls by tag.
- The chart owns `listen` and `admin` of the configuration, and refuses inline
  secrets, which would land in the ConfigMap.
- `configTemplate` takes the configuration as a text, in place of `config`:
  `tsigoat.config` renders it with `tpl`, parses it, runs the checks of
  `config` on it, and writes the parsed form, so that the ConfigMap holds what
  the checks read. The schema does not cover it: a field that tsigoat does not
  know reaches the ConfigMap, and fails the pod.
- `extraVolumesTemplate` takes volumes as a text, added after those of
  `extraVolumes`: `tsigoat.extraVolumesTemplate` renders it with `tpl`, parses
  it, refuses what is not a list of mappings, and writes the parsed form, so
  that the Deployment holds volumes however the text is indented.
- `test/chart/valid` and `examples/helm/*.values.yaml` must render and pass
  the checks; `test/chart/invalid/<name>.yaml` must fail with every line of
  `<name>.expect.txt`; `test/chart/alerts.test.yaml` tests the alerts.
- The alerts link to their sections of `docs/operations.md`.
- `chart/dashboards/tsigoat.json` is the Grafana dashboard: the chart puts
  it in a ConfigMap for the dashboard sidecar of Grafana with
  `grafanaDashboard.enabled`, and `docs/operations.md#dashboard` offers it
  for import. Its data source is a variable, which an export of Grafana for
  sharing externally would replace with an input that the sidecar cannot
  fill. Every Go program exposes the process and runtime metrics of its
  Process row: their queries select `$job` and `$instance`, whose variables
  have no `allValue`, so that All lists the targets of tsigoat rather than
  match every target. `TestDashboard` (`internal/metrics`) checks both, and
  that its queries name metrics and labels that tsigoat exposes;
  `TestGrafanaDashboard` (`test/chart`) checks the ConfigMap.

## Documentation

`README.md` presents tsigoat and links to `docs/`: `configuration.md`,
`clients.md`, `powerdns.md`, `providers.md` with `cloudflare.md`, `ovh.md`
and `scaleway.md`, `rfc2136.md`, `webhook.md`, `operations.md`,
`security.md`, and
`architecture.md` for contributors; and to `chart/README.md` for Kubernetes.
A change of behavior updates the page that describes it. `docs/local/` is ignored by git: it holds the French working
notes of the restart (analysis with the P*/A* defect identifiers, restart plan
with the D* decisions, tooling), which must never be committed.

## Conventions

- Everything in the repository is in English, but `docs/local/`.
- Conventional Commits; semantic-release computes the next version from them
  (`feat:` a minor, `fix:`, `perf:`, `security:` and `deps:` a patch, a
  breaking change a minor in 0.x, the other types no release) and writes the
  notes. The types are those of `CONTRIBUTING.md`: a dependency bump is
  `deps:`, whatever the dependency, as Renovate titles its own, and
  `security:` when it fixes a vulnerability; `chore`, `ci`, `refactor`,
  `test` and `build` stay out of the notes.
- Releases: `main` makes release candidates, `release` (moved forward to a
  tested commit of main) stable versions. `tag.yaml` runs semantic-release
  (`.releaserc.mjs`; `.github/release` pins the engine,
  `@semantic-release/core`, and its plugins, which `semantic-release.mjs`
  runs, rather than the `semantic-release` package, which brings a whole npm
  along): tag, draft release with the notes, then a dispatch of
  `release.yaml` on the tag, which runs the gates, GoReleaser (attaches to
  the draft, `use_existing_draft`), the chart, then publishes the draft once
  it holds every file and announces it with semantic-release-slack-bot
  (`.github/release/announce.mjs`). A tag moves only before anything of its
  version left the repository.
- golangci-lint must pass clean, without path exclusions. Every `//nolint`
  names its linter and explains why.
- Tests sit next to the code; table-driven for parsers; `Fuzz*` targets for
  code that parses untrusted bytes. The build tags of the test packages
  (`chart`, `differential`, `e2e`, `live`) are listed in `.golangci.yml`, and
  in `.zed/settings.json` and `.vscode/settings.json`, which give them to
  gopls.
- Single sources of truth: Go toolchain in `go.mod` (`toolchain`, which the
  golang image of `dagger/base.go` matches: `task check:toolchain`), Dagger version in
  `dagger-module.toml` (`engineVersion`), pinned images in `dagger/base.go` (tracked by Renovate).
