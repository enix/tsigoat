package main

import (
	"dagger/tsigoat/internal/dagger"
)

// Pinned versions. Renovate tracks the `<name>Image = "..."` literals and the
// versions of the tools below them. Each has a declaration of its own: gofmt
// would align those of a group, and refuse the line that Renovate writes.

// Images.
const golangImage = "golang:1.27.5-alpine@sha256:5f45016684b61f62471a0fb44e9f5db16a4583df2cd2897c8e601123415c124d"
const alpineImage = "alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"
const markdownlintImage = "davidanson/markdownlint-cli2:v0.24.2@sha256:c768e94d8bb161c449bde28f60656929ca1f02c3010a405f65c9cac71563a889"
const actionlintImage = "rhysd/actionlint:1.7.12@sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667"
const zizmorImage = "ghcr.io/zizmorcore/zizmor:1.33.1@sha256:ecd3ffe6158de1322e05a044ed43749bee12b1dccb7e1a7859bc6ac4b2a1c516"
const hadolintImage = "hadolint/hadolint:v2.16.1@sha256:e34c5043282e5d76212d5aff8e0cf002fb9348d6ccf19bd487b4a4675a16ff6d"
const renovateImage = "renovate/renovate:45.60.5@sha256:4e8dd3eb428d263a86c5a091135463b23e78ceb05fa91ad8f965bed57daa016f"
const trivyImage = "aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"
const gitleaksImage = "ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"
const pdns49Image = "powerdns/pdns-auth-49:4.9.21@sha256:f109e995c39df2632583a88214173967523ce3e6fe1fd36d02e0b400e4c03472"
const pdns50Image = "powerdns/pdns-auth-50:5.0.11@sha256:5571317542ae58b9694db14b513eb738b810a99840b402c96cef375ea0e7eae9"
const toxiproxyImage = "ghcr.io/shopify/toxiproxy:2.13.0@sha256:5d3dae09bc185dcc5ff6cf43abf6062a4a720aff0c4306a471e773acdcd107aa"
const kubeconformImage = "ghcr.io/yannh/kubeconform:v0.8.0@sha256:faffaf43f95aa6425306e1ab8d6fcad72acb9049158f38e574c085ea1ec0f64e"
const helmImage = "alpine/helm:4.3.3@sha256:7a67b35df96f2ebc295072d4748a82853224c8ea70eed5aaddc107482d0589ba"
const helmDocsImage = "jnorwood/helm-docs:v1.16.0@sha256:298b12249619de580f64501e804928411c36df0de43e62f58ffcfa3ef5068229"
const helmSchemaImage = "ghcr.io/dadav/helm-schema:v0.25.0@sha256:efba020240bc4a27062f2724f8ef2b4fc4c3e6c0513068b0605d4be482f45061"
const prometheusImage = "quay.io/prometheus/prometheus:v3.17.0@sha256:6f3b8b7ead4fb2d146b89503b5d244ee51dfa58316badee0fabbbca78c141438"
const pebbleImage = "ghcr.io/letsencrypt/pebble:2.10.3@sha256:0c81f05db371f436c97fb894bd6d2ab8fc9c8e2ce40f8bef8a8e15941bcd75ef"
const legoImage = "goacme/lego:v5.10.3@sha256:0fa29493509862be957ae838f71b1694dc62f57bd39deedad339b9d62d43bbf3"
const certbotImage = "certbot/dns-rfc2136:v5.12.0@sha256:e7d973c18670cb2aef4fa26ebecc0f4c5f8fb88b78d703afcca6a6a01a5d8b36"
const goreleaserImage = "ghcr.io/goreleaser/goreleaser:v2.20.7@sha256:c489b310547c51db587a9dee3650d5129b5a63ba10c11d61b96ec30e7d1b96e6"
const nodeImage = "node:26.15.0-alpine@sha256:df75aada7d777a1df91caffb68473c444bd6c9704280d878e6d66b4f638a58d3"
const debianImage = "debian:13.8-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"
const almalinuxImage = "almalinux:10.3@sha256:ccf217024b3d5e268cc208d1edb384a1edee6359370cf6ea1ecbc42254e57375"
const k3sImage = "rancher/k3s:v1.37.3-k3s1@sha256:80bfd663457d6bab8f12c97a6023bd681ceca2a3e9de8279e995665a33a2b956"
const kubectlImage = "alpine/k8s:1.37.4@sha256:cab28545efcaa712d0493994d01040683f625ee4db65aa43c37d8e666a65a887"

// The chart at oci://quay.io/jetstack/charts/cert-manager.
const certManagerChart = "v1.21.3"

// Tools installed with `go install`. The vulnerability database of govulncheck is
// the one of the day.
const golangciLint = "v2.16.0"
const gotestsumModule = "v1.13.0"
const gremlinsModule = "v0.9.1"
const govulncheckModule = "v1.11.0"

// goBase returns a Go container with go.mod/go.sum prefetched and the module
// and build caches mounted. Every Go-flavoured function starts here.
func goBase(source *dagger.Directory) *dagger.Container {
	return dag.Container().
		From(golangImage).
		WithEnvVariable("GOTOOLCHAIN", "auto").
		WithEnvVariable("CGO_ENABLED", "0").
		WithMountedCache("/go/pkg/mod", dag.CacheVolume("go-mod")).
		WithMountedCache("/root/.cache/go-build", dag.CacheVolume("go-build")).
		WithWorkdir("/src").
		WithFile("/src/go.mod", source.File("go.mod")).
		WithFile("/src/go.sum", source.File("go.sum")).
		WithExec([]string{"go", "mod", "download"}).
		WithDirectory("/src", source)
}

// golangciBase stages golangci-lint compiled from source against the project
// toolchain, so that its analyzers understand the Go version in go.mod.
func golangciBase(source *dagger.Directory) *dagger.Container {
	return goBase(source).
		WithExec([]string{
			"go", "install",
			"github.com/golangci/golangci-lint/v2/cmd/golangci-lint@" + golangciLint,
		})
}
