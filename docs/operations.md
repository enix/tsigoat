# Operations

## Command line

| Command | Purpose |
| --- | --- |
| `tsigoat serve` | Serve DNS updates until SIGINT or SIGTERM, then for the shutdown delay, then finish the updates in progress |
| `tsigoat check-config` | Validate the configuration and print its warnings; `--backends` also reads every zone through its backend; exit code 1 when a check fails |
| `tsigoat version` | Print the version and the build details; `--short` for the version only |

`serve` and `check-config` read `--config`, `/etc/tsigoat/config.yaml` by
default. `serve` also takes:

| Flag | Meaning |
| --- | --- |
| `--listen` | DNS address, repeatable; replaces `listen` |
| `--admin-listen` | Address of the administration server; replaces `admin.listen` |
| `--log-format` | `text`, the default, or `json` |
| `--log-level` | `debug`, `info`, the default, `warn` or `error` |
| `--auto-gomemlimit` | Set the Go memory limit from the cgroup; on by default |
| `--shutdown-delay` | Time to go on serving after SIGINT or SIGTERM, while `/readyz` answers 503; 0 by default, 5 seconds in the chart |

A request runs for at most ten seconds, backend calls included; an update
that fails at a hosted provider may go on for up to fifteen seconds more, to
read its records back or to restore them. On SIGINT or SIGTERM, `/readyz`
answers 503 at once, and tsigoat goes on serving for its `--shutdown-delay`,
so that the Services and the load balancers stop sending it requests first.
Then it stops listening on every address at once, and finishes the requests
in progress, for 26 seconds at most: give it the delay and 26 seconds to
stop, as the 40 seconds of the `terminationGracePeriodSeconds` of the chart
do with its delay of 5 seconds.

## Container images

The images are published on `ghcr.io/enix/tsigoat`, `quay.io/enix/tsigoat`
and `docker.io/enix/tsigoat`, for amd64, arm64 and riscv64:

- `<version>` and `latest` are built `FROM scratch`: the static binary and
  nothing else;
- `<version>-busybox` and `busybox` add a shell, for debugging.

Each image holds every platform under one digest, the same on the three
registries; the chart of a release pulls its image by that digest.

Both run `serve` as user 65534, read `/etc/tsigoat/config.yaml`, listen on
port 5353 over UDP and TCP, and expose 9153 for the administration server:

```sh
docker run --rm -p 53:5353/udp -p 53:5353/tcp \
  -v "$PWD/config.yaml:/etc/tsigoat/config.yaml:ro" ghcr.io/enix/tsigoat
```

## Packages

Each release holds deb and rpm packages for amd64, arm64 and riscv64, which
`checksums.txt` lists, so that its signature covers them
([SECURITY.md](../SECURITY.md#verifying-releases)). They install the static
binary, a systemd unit and the system user `tsigoat`:

```sh
# Debian, Ubuntu
curl -LO https://github.com/enix/tsigoat/releases/download/v<version>/tsigoat_<version>_amd64.deb
sudo apt install ./tsigoat_<version>_amd64.deb
# RHEL, Fedora
sudo dnf install https://github.com/enix/tsigoat/releases/download/v<version>/tsigoat-<version>-1.x86_64.rpm
```

The service waits for `/etc/tsigoat/config.yaml`, which
`/usr/share/doc/tsigoat/examples/config.yaml` shows with every setting. Write
it, keep the secrets in files that the group `tsigoat` reads, check the
configuration as the user of the service, then start it:

```sh
openssl rand -base64 32 | sudo install -m 0640 -g tsigoat /dev/stdin /etc/tsigoat/acme.key
sudo -u tsigoat tsigoat check-config
sudo systemctl enable --now tsigoat
```

The unit runs tsigoat as `tsigoat`, in a hardened sandbox, with the sole
capability of binding the ports below 1024, such as 53. An upgrade restarts
the service if it runs; the removal of the package stops it, and leaves
`/etc/tsigoat` and the user. There is no apt or dnf repository: an upgrade
takes the packages of the next release.

## Kubernetes

The Helm chart of [chart](../chart) deploys tsigoat; [its
README](../chart/README.md) covers its installation, its values, exposing
tsigoat out of the cluster and monitoring it.
[examples/helm](../examples/helm) holds values files, for cert-manager and
for clients outside the cluster, and a cert-manager ClusterIssuer.

The chart runs two replicas by default, with a rolling update and a
PodDisruptionBudget: [Several instances](#several-instances) tells what they
keep of RFC 2136, and how to keep it all. The pods pass the restricted Pod
Security profile, and their probes use `/healthz` and `/readyz`.
The DNS Service and the Service of the administration server are apart, so
that exposing the first never exposes the second.

## Several instances

Several instances of tsigoat may serve the same zones, such as the replicas
of the chart, so that one of them may stop. Each instance serializes the
updates of a zone; between instances, the records that an update adds and
removes apply to the records as they stand at the backend, so that concurrent
updates keep each other's records: the challenges of a certificate and of its
wildcard, sent at once to two instances, both stay. This is a deliberate
choice, for availability, and of little consequence for ACME clients, whose
updates add and remove values. It holds with the hosted providers, and with
PowerDNS since 4.9.12 and 5.0.2, which apply EXTEND and PRUNE to the records
as they stand: with an older PowerDNS, every change replaces its RRset whole,
as its instance read it, and concurrent updates of an RRset drop each
other's records; run a single instance in front of it.

A few guarantees of RFC 2136 hold within an instance alone:

- an update that changes the TTL of an RRset replaces it whole, as its
  instance read it, and drops a record that another instance added meanwhile;
- the prerequisites of an update hold on what its instance read, not at the
  time of its write;
- an update that adds a CNAME where another instance adds other data, or the
  reverse, may leave both;
- two updates that change the same RRsets apply to each RRset in some order,
  not each one whole before the other.

To keep them all, run a single instance: with the chart, set `replicaCount`
to 1, and `strategy.type` to `Recreate`, which stops the old pod before it
starts the new one. Kubernetes holds that during the rollouts of the
Deployment alone: a pod deleted by hand or evicted gets its replacement at
once, while it serves for its shutdown delay, then finishes its updates in
progress, for 26 seconds at most,
which may then race with those of the new pod. Avoid deleting the pod while
updates run, such as during the renewals of cert-manager. Session affinity
keeps the guarantees above for the updates of one
client alone: with `service.sessionAffinity` set to `ClientIP` in the chart,
or a routing by client in a CNI or an external load balancer, the updates of
a client go to one instance, which serializes them, such as the concurrent
challenges of one cert-manager; but two clients may still update a zone
through two instances, and a client whose instance stops moves to another
one. The relays need neither: an RFC 2136 name server applies each update
whole, and a webhook endpoint applies the updates of a zone one at a time.

## Logs

tsigoat logs to the standard error, one line per event, as text or JSON.

`serve` ends with one entry, `msg=stopped`: at `INFO` after SIGINT or SIGTERM,
and at `ERROR` when it stops on a failure, which its `error` field tells. A
configuration that does not load gives `error="invalid configuration"`, its
`path`, and its `errors`, one per setting, such as `keys[0].secretFile: not
valid base64, in /run/secrets/tsigoat/acme`. Only the flags that come before the
log, such as an unknown `--log-format`, fail with a plain line.

A request whose processing panics, on a bug, gets SERVFAIL, and the log gets
`msg="panic serving a request"` at `ERROR`, with the `panic` and its `stack`:
tsigoat goes on serving the other requests. Please report such an entry. The
administration server logs its own errors with `server=admin`.

Every update ends with one entry, `msg=update`:

| Field | Content |
| --- | --- |
| `remote` | Address of the client |
| `key` | Key that signed the update; absent when unsigned |
| `zone` | Zone of the update |
| `rcode` | Response code |
| `reason` | Why the update was rejected, for REFUSED, FORMERR, NOTZONE and failed prerequisites, or why the backend turned it down, such as `the policy does not allow delete _acme-challenge.example.com. TXT "challenge-value"` |
| `error` | Why it failed, for SERVFAIL |
| `prerequisites` | Prerequisite section of the request, as nsupdate writes it: `yxdomain`, `nxdomain`, `yxrrset` or `nxrrset`, with the name, then the type and the data that it names |
| `updates` | Update section of the request, as nsupdate writes it, such as `add _acme-challenge.www.example.com. 60 TXT "challenge-value"`, or `delete` with the name, then the type and the data that it names |
| `changes` | Changes applied, such as `add _acme-challenge.www.example.com. TXT 60 ["challenge-value"]`, `remove` for the records removed, and `replace` or `delete` for whole RRsets; `[]` for an update that changed nothing, such as an addition of a record that the zone holds; absent when tsigoat did not compute them: a rejected update, or one that a relay applied |
| `ttl_raised` | RRsets whose TTL tsigoat raised to the minimum of the provider, such as `www.example.com. TXT 30 to 60` |
| `duration_seconds` | Time to process the update, in seconds, including the wait behind the other updates of the zone |

The request fields come with every update of a zone that tsigoat serves,
once its sections parse.

The level tells the outcome: `INFO` for applied updates and failed
prerequisites, `WARN` for rejected ones, `ERROR` for failures. A request whose
TSIG signature does not verify logs `TSIG verification failed` at `WARN`, with
the key, the algorithm and the TSIG error; for an algorithm mismatch, also the
algorithm of the key.

## Metrics

With `admin.listen` set, tsigoat serves over HTTP:

| Endpoint | Answer |
| --- | --- |
| `/healthz` | 200 while the process runs |
| `/readyz` | 200 while tsigoat serves DNS, 503 before, and from SIGINT or SIGTERM on |
| `/metrics` | Prometheus metrics |

| Metric | Labels |
| --- | --- |
| `tsigoat_dns_responses_total` | `opcode`, `rcode`, `zone`, `key`, `algorithm` |
| `tsigoat_dns_response_duration_seconds` | `opcode` |
| `tsigoat_tsig_failures_total` | `error`: BADKEY, BADSIG, BADTIME or BADTRUNC |
| `tsigoat_tsig_key_last_use_timestamp_seconds` | `key`, `algorithm`: time of the last request that the key signed |
| `tsigoat_backend_calls_total` | `backend`, `operation` (lookup, apply; relay and check for the `rfc2136` and `webhook` backends), `result` (success, error, or indeterminate when tsigoat could not tell whether a write applied) |
| `tsigoat_backend_call_duration_seconds` | `backend`, `operation` |
| `tsigoat_backend_last_indeterminate_timestamp_seconds` | `backend`: time of the last call whose outcome is unknown, 0 when there was none |
| `tsigoat_build_info` | `version`, `revision`, `goversion` |

The Go runtime and process metrics come too. The `zone` and `key` labels only
take configured names, empty otherwise, so that clients cannot grow the
series. `algorithm` tracks the remaining use of HMAC-MD5 and HMAC-SHA1.

The administration server has no authentication: keep it on a private
network.

## Dashboard

[`chart/dashboards/tsigoat.json`](../chart/dashboards/tsigoat.json) is a
Grafana dashboard of these metrics: the updates by response code, zone and
key, the response times, the TSIG failures and the keys with the time of
their last request, the calls to the backends with their failures and
durations, and the CPU and memory of each instance. Its panels name the
alerts that watch what they show.

The Helm chart installs it with `grafanaDashboard.enabled`, for the dashboard
sidecar of Grafana. Elsewhere, import the file in Grafana (Dashboards, New,
Import): its variables select the Prometheus data source, then the
namespace, job and instance of the targets, and the zone and backend; the
namespace takes every value when the targets have none.

## Alerts

The chart creates a PrometheusRule with the following alerts when
`prometheusRules.enabled` is set; each links to its section below.

### TsigoatBackendErrors

Calls to a backend have failed for ten minutes, and the updates of its zones
fail with SERVFAIL. The `error` field of the `msg=update` log entries tells
why. Check that tsigoat reaches the API, through network policies, name
resolution and TLS, and that its API key is valid: `tsigoat check-config
--backends` checks every zone through its backend. For an `rfc2136` backend,
also check that the server knows the key of tsigoat and grants it the
updates, see [RFC 2136 servers](rfc2136.md#setting-up-the-server); for a
`webhook` backend, the status that the endpoint answers, in the logs.

### TsigoatUncertainUpdates

tsigoat could not tell whether an update applied: a write timed out, or the
connection broke after the request left, and reading the records back did
not tell either; undoing a failed update at OVHcloud failed, or a request
that failed there may still apply; an RFC 2136 server gave an answer that
tsigoat cannot verify, unsigned, NOTAUTH or a TSIG error, or a
webhook endpoint answered 5xx. The client got SERVFAIL, but the zone may hold
all of the update, part of it, or none. The
`msg=update` log entry, whose `error` starts with `outcome unknown`, names the
changes: compare them with the zone, through the provider, and fix it by hand
if needed. A client that retries its update brings the RRsets to their wanted
content anyway, since tsigoat reads them again. A TSIG error in the log of
an `rfc2136` backend, such as BADSIG or BADKEY, tells that the server does
not know the key of tsigoat as configured: `tsigoat check-config --backends`
checks it.

### TsigoatUpdatesFailing

Updates of a zone have failed with SERVFAIL for ten minutes. The `error`
field of their `msg=update` log entries tells why: a failing backend, which
TsigoatBackendErrors reports too, a zone missing from its backend, or a
backend too slow for the ten seconds that a request may last.

### TsigoatSignatureFailures

Requests have failed TSIG verification more than once every ten seconds, for
fifteen minutes: BADKEY for an unknown key or another algorithm than the one
of the key, BADSIG for a wrong secret, BADTIME for a clock beyond the time
margin of the signature, BADTRUNC for a client that truncates its MACs, which
tsigoat does not accept. The `TSIG verification failed` log entries name the
client, the key and the algorithm. A steady flow from unknown clients rather
tells of a probe: restrict who reaches the DNS port.

### TsigoatLegacyAlgorithm

A key has signed requests with HMAC-MD5 or HMAC-SHA1 within a day; RFC 8945
deprecates both. tsigoat binds one algorithm to each key: move the clients
of the key to HMAC-SHA256 together with the key, or give the moved clients a
new HMAC-SHA256 key. cert-manager signs with HMAC-MD5 unless its issuer sets
`tsigAlgorithm: HMACSHA256`.
