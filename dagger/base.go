package main

import (
	"dagger/tsigoat/internal/dagger"
)

// Pinned versions. Renovate tracks the `<name>Image = "..."` literals and the
// versions of the tools below them. Each has a declaration of its own: gofmt
// would align those of a group, and refuse the line that Renovate writes.

// Images.
const golangImage = "golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa"
const alpineImage = "alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"
const markdownlintImage = "davidanson/markdownlint-cli2:v0.25.0@sha256:b08223e17462fa15145e5ec429cd965cda4f9bc006ead6cd4dacc7de1a4edb06"
const actionlintImage = "rhysd/actionlint:1.7.12@sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667"
const zizmorImage = "ghcr.io/zizmorcore/zizmor:1.34.0@sha256:7f345fd799c6c70a228d2e32e36cd5cf679fd622bc4431bc9cd8a8c02cda27c3"
const hadolintImage = "hadolint/hadolint:v2.20.0@sha256:7e7f666cce0dbb21a0e4b0fea3de46ad2bb721202c45ec6653412292fce94d42"
const renovateImage = "renovate/renovate:45.60.5@sha256:4e8dd3eb428d263a86c5a091135463b23e78ceb05fa91ad8f965bed57daa016f"
const trivyImage = "aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"
const gitleaksImage = "ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"
const pdns49Image = "powerdns/pdns-auth-49:4.9.21@sha256:f109e995c39df2632583a88214173967523ce3e6fe1fd36d02e0b400e4c03472"
const pdns50Image = "powerdns/pdns-auth-50:5.0.11@sha256:5571317542ae58b9694db14b513eb738b810a99840b402c96cef375ea0e7eae9"
const toxiproxyImage = "ghcr.io/shopify/toxiproxy:2.13.0@sha256:5d3dae09bc185dcc5ff6cf43abf6062a4a720aff0c4306a471e773acdcd107aa"
const kubeconformImage = "ghcr.io/yannh/kubeconform:v0.8.0@sha256:faffaf43f95aa6425306e1ab8d6fcad72acb9049158f38e574c085ea1ec0f64e"
const helmImage = "alpine/helm:4.3.3@sha256:7a67b35df96f2ebc295072d4748a82853224c8ea70eed5aaddc107482d0589ba"
const helmDocsImage = "jnorwood/helm-docs:v1.16.1@sha256:2a582075b544e7cd3aa4d8aed78d3bd206b2e547ec5cb9c66ffb4cbde75f0525"
const helmSchemaImage = "ghcr.io/dadav/helm-schema:v0.25.0@sha256:efba020240bc4a27062f2724f8ef2b4fc4c3e6c0513068b0605d4be482f45061"
const prometheusImage = "quay.io/prometheus/prometheus:v3.17.0@sha256:6f3b8b7ead4fb2d146b89503b5d244ee51dfa58316badee0fabbbca78c141438"
const pebbleImage = "ghcr.io/letsencrypt/pebble:2.10.3@sha256:0c81f05db371f436c97fb894bd6d2ab8fc9c8e2ce40f8bef8a8e15941bcd75ef"
const legoImage = "goacme/lego:v5.10.3@sha256:0fa29493509862be957ae838f71b1694dc62f57bd39deedad339b9d62d43bbf3"
const certbotImage = "certbot/dns-rfc2136:v5.12.1@sha256:364af9045636fe70e7222d33e3a179880ae90b68bc404e51fed9296e2534c336"
const goreleaserImage = "ghcr.io/goreleaser/goreleaser:v2.20.7@sha256:c489b310547c51db587a9dee3650d5129b5a63ba10c11d61b96ec30e7d1b96e6"
const nodeImage = "node:26.15.1-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33"
const debianImage = "debian:13.8-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979"
const almalinuxImage = "almalinux:10.3@sha256:ccf217024b3d5e268cc208d1edb384a1edee6359370cf6ea1ecbc42254e57375"
const k3sImage = "rancher/k3s:v1.37.4-k3s1@sha256:df13d70f3ae9f8b4fc60516ef6c78d6f7da7367e41016611ed9a7f2e9b804f9a"
const kubectlImage = "alpine/k8s:1.38.0@sha256:458c9a0c7d1d2b41405b932f03a55d0564b303d29ef65b6e7fbfdd0c989b47a9"

// The chart at oci://quay.io/jetstack/charts/cert-manager.
const certManagerChart = "v1.22.0"

// Tools installed with `go install`. The vulnerability database of govulncheck is
// the one of the day.
const golangciLint = "v2.16.0"
const gotestsumModule = "v1.13.0"
const gremlinsModule = "v0.10.2"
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
