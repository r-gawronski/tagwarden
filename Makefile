# Image URL to use all building/pushing image targets
IMG ?= controller:latest
# YEAR defines the year value used for substituting the YEAR placeholder in the boilerplate header.
YEAR ?= $(shell date +%Y)

# Get the currently used golang install path (in GOPATH/bin, unless GOBIN is set)
ifeq (,$(shell go env GOBIN))
GOBIN=$(shell go env GOPATH)/bin
else
GOBIN=$(shell go env GOBIN)
endif

# CONTAINER_TOOL defines the container tool to be used for building images.
# Be aware that the target commands are only tested with Docker which is
# scaffolded by default. However, you might want to replace it to use other
# tools. (i.e. podman)
CONTAINER_TOOL ?= docker

# Setting SHELL to bash allows bash commands to be executed by recipes.
# Options are set to exit when a recipe line exits non-zero or a piped command fails.
SHELL = /usr/bin/env bash -o pipefail
.SHELLFLAGS = -ec

.PHONY: all
all: build

##@ General

# The help target prints out all targets with their descriptions organized
# beneath their categories. The categories are represented by '##@' and the
# target descriptions by '##'. The awk command is responsible for reading the
# entire set of makefiles included in this invocation, looking for lines of the
# file as xyz: ## something, and then pretty-format the target and help. Then,
# if there's a line with ##@ something, that gets pretty-printed as a category.
# More info on the usage of ANSI control characters for terminal formatting:
# https://en.wikipedia.org/wiki/ANSI_escape_code#SGR_parameters
# More info on the awk command:
# http://linuxcommand.org/lc3_adv_awk.php

.PHONY: help
help: ## Display this help.
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

##@ Development

.PHONY: manifests
manifests: controller-gen ## Generate WebhookConfiguration, ClusterRole and CustomResourceDefinition objects.
	"$(CONTROLLER_GEN)" rbac:roleName=manager-role crd webhook paths="./..." output:crd:artifacts:config=config/crd/bases

.PHONY: generate
generate: controller-gen ## Generate code containing DeepCopy, DeepCopyInto, and DeepCopyObject method implementations.
	"$(CONTROLLER_GEN)" object:headerFile="hack/boilerplate.go.txt",year=$(YEAR) paths="./..."

.PHONY: notice
notice: ## Regenerate NOTICE from the NOTICE files of compiled-in Go modules.
	hack/notice.sh

GIT_CLIFF_IMAGE ?= orhunp/git-cliff:2.10.0

.PHONY: changelog
# A pre-release lists the commits since the last tag. A final release lists every
# commit since the last final tag, so its section repeats its release candidates.
CHANGELOG_RANGE = $(if $(findstring -,$(VERSION)),--unreleased,$$(git describe --tags --abbrev=0 --exclude '*-*')..HEAD --ignore-tags 'v.*-.*')

.PHONY: changelog
changelog: ## Write the VERSION section of CHANGELOG.md from the commits since the last tag (last final tag for a final VERSION).
	@test -n "$(VERSION)" || { echo "usage: make changelog VERSION=x.y.z" >&2; exit 1; }
	@set -e; n=$$(mktemp); o=$$(mktemp); trap 'rm -f "$$n" "$$o"' EXIT; \
	docker run --rm -v "$$PWD":/app -w /app $(GIT_CLIFF_IMAGE) $(CHANGELOG_RANGE) --tag v$(VERSION) --strip header > "$$n"; \
	awk 'FNR==NR { new = new $$0 "\n"; next } { print } /^## \[Unreleased\]/ { sub(/\n+$$/, "\n", new); printf "\n%s", new }' "$$n" CHANGELOG.md > "$$o"; \
	cat "$$o" > CHANGELOG.md

.PHONY: fmt
fmt: ## Run go fmt against code.
	go fmt ./...

.PHONY: vet
vet: ## Run go vet against code.
	go vet ./...

.PHONY: test
test: manifests generate fmt vet setup-envtest ## Run tests.
	KUBEBUILDER_ASSETS="$(shell "$(ENVTEST)" use $(ENVTEST_K8S_VERSION) --bin-dir "$(LOCALBIN)" -p path)" go test $$(go list ./... | grep -v /e2e) -coverprofile cover.out

# One process per (mirrors, workers) pair, so the metrics and the heap of a
# run stay separate. Envtest has no CronJob controller: it measures the
# manager only. Takes several minutes. Narrow it with SCALE_MIRRORS and
# SCALE_WORKERS, for example: make test-scale SCALE_MIRRORS="1000" SCALE_WORKERS="4".
SCALE_MIRRORS ?= 1000 2000
SCALE_WORKERS ?= 1 4 8

.PHONY: test-scale
test-scale: manifests generate setup-envtest ## Measure reconcile latency, API requests and memory at SCALE_MIRRORS x SCALE_WORKERS (not part of test).
	@for n in $(SCALE_MIRRORS); do for w in $(SCALE_WORKERS); do \
		KUBEBUILDER_ASSETS="$(shell "$(ENVTEST)" use $(ENVTEST_K8S_VERSION) --bin-dir "$(LOCALBIN)" -p path)" \
		SCALE_MIRRORS=$$n SCALE_WORKERS=$$w go test -v -tags=scale -run '^TestScale$$' -count=1 -timeout 60m ./internal/controller/ > bin/scale-$$n-$$w.log 2>&1; rc=$$?; grep '^SCALE\|^---\|^FAIL\|^ok' bin/scale-$$n-$$w.log; [ $$rc -eq 0 ] || { echo "failed, full output: bin/scale-$$n-$$w.log"; exit 1; }; \
	done; done

# TODO(user): To use a different vendor for e2e tests, modify the setup under 'tests/e2e'.
# The default setup assumes Kind is pre-installed and builds/loads the Manager Docker image locally.
# kubectl kuberc is disabled by default for test isolation; enable with:
# - KUBECTL_KUBERC=true
KIND_CLUSTER ?= tagwarden-test-e2e
export KIND_CLUSTER
# Node image of every e2e cluster. The default is the oldest supported
# Kubernetes (docs/kubernetes-versions.md), the one place its digest lives.
# An empty value, as in the CI leg of the newest version, falls back to it too;
# set a full kindest/node:<tag>@sha256:<digest> to test another version.
KIND_NODE_IMAGE_OLDEST := kindest/node:v1.33.12@sha256:3f5c8443c620245e4d355cfe09e96a91ead32ceaa569d3f1ca9edf0cb2fe2ff4
KIND_NODE_IMAGE ?= $(KIND_NODE_IMAGE_OLDEST)
# The kind targets use their own kubeconfig, never ~/.kube/config: kind rewrites
# its current-context, and parallel runs or other contexts there must not be hit.
E2E_TARGETS = setup-test-e2e test-e2e test-e2e-target test-e2e-gate test-e2e-upgrade cleanup-test-e2e
$(E2E_TARGETS): export KUBECONFIG = $(LOCALBIN)/kubeconfig-$(KIND_CLUSTER)

.PHONY: setup-test-e2e
setup-test-e2e: kind ## Set up a Kind cluster for e2e tests if it does not exist
	@command -v $(KIND) >/dev/null 2>&1 || { \
		echo "Kind is not installed. Please install Kind manually."; \
		exit 1; \
	}
	@case "$$($(KIND) get clusters)" in \
		*"$(KIND_CLUSTER)"*) \
			echo "Kind cluster '$(KIND_CLUSTER)' already exists. Skipping creation." ;; \
		*) \
			echo "Creating Kind cluster '$(KIND_CLUSTER)'..."; \
			$(KIND) create cluster --name $(KIND_CLUSTER) --image $(or $(KIND_NODE_IMAGE),$(KIND_NODE_IMAGE_OLDEST)) ;; \
	esac

.PHONY: test-e2e
test-e2e: setup-test-e2e manifests generate fmt vet ## Run the e2e tests. Expected an isolated environment using Kind.
	KIND=$(KIND) KIND_CLUSTER=$(KIND_CLUSTER) go test -tags=e2e ./test/e2e/ -v -ginkgo.v -ginkgo.label-filter='!gate && !upgrade' -timeout 30m
	$(MAKE) cleanup-test-e2e

# The gate tests download the vulnerability DB (about 1.6 GiB unpacked) and
# pull images from the internet, so they stay out of test-e2e.
.PHONY: test-e2e-gate
test-e2e-gate: setup-test-e2e manifests generate fmt vet ## Run the vulnerability gate e2e tests (large DB download, internet).
	KIND=$(KIND) KIND_CLUSTER=$(KIND_CLUSTER) go test -tags=e2e ./test/e2e/ -v -ginkgo.v -ginkgo.label-filter=gate -timeout 60m
	$(MAKE) cleanup-test-e2e

# Installs the latest release, upgrades to this checkout. Needs the internet.
.PHONY: test-e2e-upgrade
test-e2e-upgrade: KIND_CLUSTER = tagwarden-upgrade-e2e
test-e2e-upgrade: setup-test-e2e manifests generate fmt vet ## Run the upgrade e2e test (last release to this checkout).
	KIND=$(KIND) KIND_CLUSTER=$(KIND_CLUSTER) go test -tags=e2e ./test/e2e/ -v -ginkgo.v -ginkgo.label-filter=upgrade -timeout 30m
	$(MAKE) cleanup-test-e2e

.PHONY: cleanup-test-e2e
cleanup-test-e2e: ## Tear down the Kind cluster used for e2e tests
	@$(KIND) delete cluster --name $(KIND_CLUSTER)

.PHONY: vulncheck
vulncheck: ## Run govulncheck at the version pinned in go.mod.
	go tool govulncheck ./...

.PHONY: lint
lint: golangci-lint ## Run golangci-lint linter
	"$(GOLANGCI_LINT)" run

.PHONY: lint-fix
lint-fix: golangci-lint ## Run golangci-lint linter and perform fixes
	"$(GOLANGCI_LINT)" run --fix

.PHONY: lint-config
lint-config: golangci-lint ## Verify golangci-lint linter configuration
	"$(GOLANGCI_LINT)" config verify

##@ Build

.PHONY: build
build: manifests generate fmt vet ## Build manager binary.
	go build -o bin/manager cmd/main.go

.PHONY: run
run: manifests generate fmt vet ## Run a controller from your host.
	go run ./cmd/main.go

# If you wish to build the manager image targeting other platforms you can use the --platform flag.
# (i.e. docker build --platform linux/arm64). However, you must enable docker buildKit for it.
# More info: https://docs.docker.com/develop/develop-images/build_enhancements/
# Override BASE_IMAGE to build from another registry, e.g.
# make docker-build IMG=<img> BASE_IMAGE=docker.io/library/golang:1.26
.PHONY: docker-build
docker-build: ## Build docker image with the manager.
	$(CONTAINER_TOOL) build $(if $(BASE_IMAGE),--build-arg BASE_IMAGE=$(BASE_IMAGE)) -t ${IMG} .

.PHONY: docker-push
docker-push: ## Push docker image with the manager.
	$(CONTAINER_TOOL) push ${IMG}

# PLATFORMS defines the target platforms for the manager image be built to provide support to multiple
# architectures. (i.e. make docker-buildx IMG=myregistry/mypoperator:0.0.1). To use this option you need to:
# - be able to use docker buildx. More info: https://docs.docker.com/build/buildx/
# - have enabled BuildKit. More info: https://docs.docker.com/develop/develop-images/build_enhancements/
# - be able to push the image to your registry (i.e. if you do not set a valid value via IMG=<myregistry/image:<tag>> then the export will fail)
# To adequately provide solutions that are compatible with multiple platforms, you should consider using this option.
PLATFORMS ?= linux/arm64,linux/amd64,linux/s390x,linux/ppc64le
.PHONY: docker-buildx
docker-buildx: ## Build and push docker image for the manager for cross-platform support
	# copy existing Dockerfile and insert --platform=${BUILDPLATFORM} into Dockerfile.cross, and preserve the original Dockerfile
	sed -e '1 s/\(^FROM\)/FROM --platform=\$$\{BUILDPLATFORM\}/; t' -e ' 1,// s//FROM --platform=\$$\{BUILDPLATFORM\}/' Dockerfile > Dockerfile.cross
	- $(CONTAINER_TOOL) buildx create --name tagwarden-builder
	$(CONTAINER_TOOL) buildx use tagwarden-builder
	- $(CONTAINER_TOOL) buildx build --push --platform=$(PLATFORMS) $(if $(BASE_IMAGE),--build-arg BASE_IMAGE=$(BASE_IMAGE)) --tag ${IMG} -f Dockerfile.cross .
	- $(CONTAINER_TOOL) buildx rm tagwarden-builder
	rm Dockerfile.cross

.PHONY: build-installer
build-installer: manifests generate kustomize ## Generate a consolidated YAML with CRDs and deployment.
	mkdir -p dist
	cd config/manager && "$(KUSTOMIZE)" edit set image controller=${IMG}
	"$(KUSTOMIZE)" build config/default > dist/install.yaml

##@ Deployment

ifndef ignore-not-found
  ignore-not-found = false
endif

.PHONY: install
install: manifests kustomize ## Install CRDs into the K8s cluster specified in ~/.kube/config.
	@out="$$( "$(KUSTOMIZE)" build config/crd 2>/dev/null || true )"; \
	if [ -n "$$out" ]; then echo "$$out" | "$(KUBECTL)" apply -f -; else echo "No CRDs to install; skipping."; fi

.PHONY: uninstall
uninstall: manifests kustomize ## Uninstall CRDs from the K8s cluster specified in ~/.kube/config. Call with ignore-not-found=true to ignore resource not found errors during deletion.
	@out="$$( "$(KUSTOMIZE)" build config/crd 2>/dev/null || true )"; \
	if [ -n "$$out" ]; then echo "$$out" | "$(KUBECTL)" delete --ignore-not-found=$(ignore-not-found) -f -; else echo "No CRDs to delete; skipping."; fi

.PHONY: deploy
deploy: manifests kustomize ## Deploy controller to the K8s cluster specified in ~/.kube/config.
	cd config/manager && "$(KUSTOMIZE)" edit set image controller=${IMG}
	"$(KUSTOMIZE)" build config/default | "$(KUBECTL)" apply -f -

.PHONY: undeploy
undeploy: kustomize ## Undeploy controller from the K8s cluster specified in ~/.kube/config. Call with ignore-not-found=true to ignore resource not found errors during deletion.
	"$(KUSTOMIZE)" build config/default | "$(KUBECTL)" delete --ignore-not-found=$(ignore-not-found) -f -

##@ Dependencies

## Location to install dependencies to
LOCALBIN ?= $(shell pwd)/bin
$(LOCALBIN):
	mkdir -p "$(LOCALBIN)"

## Tool Binaries
KUBECTL ?= kubectl
KIND ?= $(LOCALBIN)/kind
KUSTOMIZE ?= $(LOCALBIN)/kustomize
CONTROLLER_GEN ?= $(LOCALBIN)/controller-gen
ENVTEST ?= $(LOCALBIN)/setup-envtest
GOLANGCI_LINT = $(LOCALBIN)/golangci-lint
KUBEBUILDER ?= $(LOCALBIN)/kubebuilder

## Tool Versions
KUSTOMIZE_VERSION ?= v5.8.1
CONTROLLER_TOOLS_VERSION ?= v0.22.0
# Matches cliVersion in PROJECT.
KUBEBUILDER_VERSION ?= v4.16.0

#ENVTEST_VERSION is the controller-runtime version to use for setup-envtest, derived from go.mod
ENVTEST_VERSION ?= $(shell v='$(call gomodver,sigs.k8s.io/controller-runtime)'; \
  [ -n "$$v" ] || { echo "Set ENVTEST_VERSION manually (controller-runtime replace has no tag)" >&2; exit 1; }; \
  printf '%s\n' "$$v")

#ENVTEST_K8S_VERSION is the version of Kubernetes to use for setting up ENVTEST binaries (i.e. 1.31)
ENVTEST_K8S_VERSION ?= $(shell v='$(call gomodver,k8s.io/api)'; \
  [ -n "$$v" ] || { echo "Set ENVTEST_K8S_VERSION manually (k8s.io/api replace has no tag)" >&2; exit 1; }; \
  printf '%s\n' "$$v" | sed -E 's/^v?[0-9]+\.([0-9]+).*/1.\1/')

# golangci-lint stays out of the go.mod tool block: upstream advises against
# installing it as a Go module dependency, and the custom build with plugins
# needs the standalone binary. Bump this version and .custom-gcl.yml by hand.
GOLANGCI_LINT_VERSION ?= v2.13.1

.PHONY: kind
kind: $(LOCALBIN) ## Build kind at the version pinned in go.mod.
	go build -o "$(LOCALBIN)/kind" sigs.k8s.io/kind

.PHONY: kustomize
kustomize: $(KUSTOMIZE) ## Download kustomize locally if necessary.
$(KUSTOMIZE): $(LOCALBIN)
	$(call go-install-tool,$(KUSTOMIZE),sigs.k8s.io/kustomize/kustomize/v5,$(KUSTOMIZE_VERSION))

.PHONY: controller-gen
controller-gen: $(CONTROLLER_GEN) ## Download controller-gen locally if necessary.
$(CONTROLLER_GEN): $(LOCALBIN)
	$(call go-install-tool,$(CONTROLLER_GEN),sigs.k8s.io/controller-tools/cmd/controller-gen,$(CONTROLLER_TOOLS_VERSION))

.PHONY: kubebuilder
kubebuilder: $(KUBEBUILDER) ## Download kubebuilder locally if necessary.
$(KUBEBUILDER): $(LOCALBIN)
	$(call go-install-tool,$(KUBEBUILDER),sigs.k8s.io/kubebuilder/v4,$(KUBEBUILDER_VERSION))

.PHONY: setup-envtest
setup-envtest: envtest ## Download the binaries required for ENVTEST in the local bin directory.
	@echo "Setting up envtest binaries for Kubernetes version $(ENVTEST_K8S_VERSION)..."
	@"$(ENVTEST)" use $(ENVTEST_K8S_VERSION) --bin-dir "$(LOCALBIN)" -p path || { \
		echo "Error: Failed to set up envtest binaries for version $(ENVTEST_K8S_VERSION)."; \
		exit 1; \
	}

.PHONY: envtest
envtest: $(ENVTEST) ## Download setup-envtest locally if necessary.
$(ENVTEST): $(LOCALBIN)
	$(call go-install-tool,$(ENVTEST),sigs.k8s.io/controller-runtime/tools/setup-envtest,$(ENVTEST_VERSION))

.PHONY: golangci-lint
golangci-lint: $(GOLANGCI_LINT) ## Download golangci-lint locally if necessary.
$(GOLANGCI_LINT): $(LOCALBIN)
	$(call go-install-tool,$(GOLANGCI_LINT),github.com/golangci/golangci-lint/v2/cmd/golangci-lint,$(GOLANGCI_LINT_VERSION))
	@test -f .custom-gcl.yml && { \
		echo "Building custom golangci-lint with plugins..." && \
		$(GOLANGCI_LINT) custom --destination $(LOCALBIN) --name golangci-lint-custom && \
		mv -f $(LOCALBIN)/golangci-lint-custom $(GOLANGCI_LINT); \
	} || true

# go-install-tool will 'go install' any package with custom target and name of binary, if it doesn't exist
# $1 - target path with name of binary
# $2 - package url which can be installed
# $3 - specific version of package
define go-install-tool
@[ -f "$(1)-$(3)" ] && [ "$$(readlink -- "$(1)" 2>/dev/null)" = "$(1)-$(3)" ] || { \
set -e; \
package=$(2)@$(3) ;\
echo "Downloading $${package}" ;\
rm -f "$(1)" ;\
GOBIN="$(LOCALBIN)" go install $${package} ;\
mv "$(LOCALBIN)/$$(basename "$(1)")" "$(1)-$(3)" ;\
} ;\
ln -sf "$$(realpath "$(1)-$(3)")" "$(1)"
endef

define gomodver
$(shell go list -m -f '{{if .Replace}}{{.Replace.Version}}{{else}}{{.Version}}{{end}}' $(1) 2>/dev/null)
endef

##@ Helm Deployment

## Helm binary to use for deploying the chart
HELM ?= helm
## Namespace to deploy the Helm release
HELM_NAMESPACE ?= tagwarden-system
## Name of the Helm release
HELM_RELEASE ?= tagwarden
## Path to the Helm chart directory
HELM_CHART_DIR ?= dist/chart
## Additional arguments to pass to helm commands
HELM_EXTRA_ARGS ?=

.PHONY: helm
helm: manifests kustomize kubebuilder ## Regenerate the Helm chart in dist/chart from config/.
	mkdir -p dist
	"$(KUSTOMIZE)" build config/helm > dist/helm-input.yaml
	"$(KUBEBUILDER)" edit --plugins=helm/v2-alpha --manifests=dist/helm-input.yaml
	rm -f .github/workflows/test-chart.yml
	@# The manager template always regenerates. Point its image at the helper
	@# that adds the optional digest, and fail if the generated line changed.
	sed -i.bak 's#^        image: ".*manager\.image\.repository.*$$#        image: {{ include "tagwarden.managerImage" . | quote }}#' dist/chart/templates/manager/manager.yaml
	rm dist/chart/templates/manager/manager.yaml.bak
	grep -q 'include "tagwarden.managerImage"' dist/chart/templates/manager/manager.yaml
	@# Add the Trivy flags in front of manager.args (see tagwarden.trivyManagerArgs).
	sed -i.bak 's#^        {{- range .Values.manager.args }}$$#        {{- with (include "tagwarden.trivyManagerArgs" .) }}{{ . | nindent 8 }}{{ end }}{{- range .Values.manager.args }}#' dist/chart/templates/manager/manager.yaml
	rm dist/chart/templates/manager/manager.yaml.bak
	grep -q 'include "tagwarden.trivyManagerArgs"' dist/chart/templates/manager/manager.yaml
	@# Declare the metrics port only when metrics are on, at metrics.port (the Service targets it).
	perl -0pi -e 's#        - containerPort: 8443\n          name: metrics\n          protocol: TCP\n#        {{- if .Values.metrics.enabled }}\n        - containerPort: {{ .Values.metrics.port }}\n          name: metrics\n          protocol: TCP\n        {{- end }}\n#' dist/chart/templates/manager/manager.yaml
	grep -q 'containerPort: {{ .Values.metrics.port }}' dist/chart/templates/manager/manager.yaml

# Kubernetes schemas kubeconform validates against. Tagwarden kinds are
# checked by test/chart, CRDs come from controller-gen.
KUBECONFORM_K8S_VERSION ?= 1.35.0
CHART_API_VERSIONS = --api-versions mirror.tagwarden.dev/v1

# promtool runs the PrometheusRule unit tests. The release tarball is checked
# against test/chart/promtool.sha256 (from the release's sha256sums.txt).
# To bump: change PROMETHEUS_VERSION and replace the four sums in that file
# with the new release's. Nothing updates them automatically.
PROMETHEUS_VERSION ?= 3.16.0
PROMTOOL ?= $(LOCALBIN)/promtool-$(PROMETHEUS_VERSION)

$(PROMTOOL): $(LOCALBIN)
	@set -e; os=$$(uname -s | tr A-Z a-z); arch=$$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/'); \
	tar="prometheus-$(PROMETHEUS_VERSION).$$os-$$arch.tar.gz"; tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	curl -fsSL -o "$$tmp/$$tar" "https://github.com/prometheus/prometheus/releases/download/v$(PROMETHEUS_VERSION)/$$tar"; \
	grep " $$tar$$" test/chart/promtool.sha256 > "$$tmp/sum"; \
	(cd "$$tmp" && { sha256sum -c sum 2>/dev/null || shasum -a 256 -c sum; }); \
	tar -xzf "$$tmp/$$tar" -C "$$tmp" --strip-components=1 "prometheus-$(PROMETHEUS_VERSION).$$os-$$arch/promtool"; \
	mv "$$tmp/promtool" "$@"

# The Harbor chart is checked against test/e2e/testdata/harbor-chart.sha256
# (the digest of its entry in https://helm.goharbor.io/index.yaml). To bump:
# change HARBOR_CHART_VERSION and the sum together.
HARBOR_CHART_VERSION ?= 1.19.5
HARBOR_CHART ?= $(LOCALBIN)/harbor-$(HARBOR_CHART_VERSION).tgz

$(HARBOR_CHART): | $(LOCALBIN)
	@set -e; tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	$(HELM) pull harbor --repo https://helm.goharbor.io --version $(HARBOR_CHART_VERSION) --destination "$$tmp"; \
	(cd "$$tmp" && { sha256sum -c "$(CURDIR)/test/e2e/testdata/harbor-chart.sha256" 2>/dev/null || shasum -a 256 -c "$(CURDIR)/test/e2e/testdata/harbor-chart.sha256"; }); \
	mv "$$tmp/harbor-$(HARBOR_CHART_VERSION).tgz" "$@"

# The specs that depend on the target registry, run against another backend.
E2E_TARGET ?= zot
.PHONY: test-e2e-target
test-e2e-target: setup-test-e2e manifests generate fmt vet $(HARBOR_CHART) ## Run the target-sensitive e2e specs against E2E_TARGET (registry2, registry3, harbor).
	KIND=$(KIND) KIND_CLUSTER=$(KIND_CLUSTER) E2E_TARGET=$(E2E_TARGET) HARBOR_CHART=$(HARBOR_CHART) go test -tags=e2e ./test/e2e/ -v -ginkgo.v -ginkgo.label-filter='mirror || prune || helmrepo || sbom' -timeout 50m
	$(MAKE) cleanup-test-e2e

.PHONY: chart-check
chart-check: $(PROMTOOL) ## Lint the chart and validate its rendered output.
	$(HELM) lint --strict $(HELM_CHART_DIR)
	for values in $(HELM_CHART_DIR)/values.yaml test/chart/example-values.yaml test/chart/trivy-values.yaml test/chart/monitoring-values.yaml; do \
		$(HELM) template tagwarden $(HELM_CHART_DIR) -n tagwarden-system -f "$$values" $(CHART_API_VERSIONS) | \
		go tool kubeconform -strict -summary -kubernetes-version $(KUBECONFORM_K8S_VERSION) \
			-skip CustomResourceDefinition,ClusterMirrorTarget,ArtifactMirror,ServiceMonitor,PrometheusRule - ; \
	done
	PROMTOOL="$(PROMTOOL)" go test -tags=chart ./test/chart/

## Release chart version (also the appVersion) and default manager image.
CHART_VERSION ?= 0.0.0-dev
CHART_IMAGE ?= registry.example.internal/tagwarden/tagwarden
CHART_PACKAGE_DIR ?= $(LOCALBIN)/chart

.PHONY: chart-package
chart-package: ## Package the chart into bin/chart with CHART_VERSION and CHART_IMAGE.
	rm -rf "$(CHART_PACKAGE_DIR)" && mkdir -p "$(CHART_PACKAGE_DIR)"
	cp -R $(HELM_CHART_DIR) "$(CHART_PACKAGE_DIR)/tagwarden"
	sed -i.bak 's#^    repository: registry\.example\.internal/tagwarden/tagwarden$$#    repository: $(CHART_IMAGE)#' "$(CHART_PACKAGE_DIR)/tagwarden/values.yaml"
	rm "$(CHART_PACKAGE_DIR)/tagwarden/values.yaml.bak"
	grep -qx '    repository: $(CHART_IMAGE)' "$(CHART_PACKAGE_DIR)/tagwarden/values.yaml"
	$(HELM) package "$(CHART_PACKAGE_DIR)/tagwarden" --version "$(CHART_VERSION)" --app-version "$(CHART_VERSION)" -d "$(CHART_PACKAGE_DIR)"
	$(HELM) lint --strict "$(CHART_PACKAGE_DIR)/tagwarden-$(CHART_VERSION).tgz"

.PHONY: install-helm
install-helm: ## Check that Helm is installed.
	@command -v $(HELM) >/dev/null 2>&1 || { echo "Helm not found. Install a released, checksummed Helm binary." >&2; exit 1; }

.PHONY: helm-deploy
helm-deploy: install-helm ## Deploy manager to the K8s cluster via Helm. Specify an image with IMG.
	IMG="$(IMG)"; $(HELM) upgrade --install $(HELM_RELEASE) $(HELM_CHART_DIR) \
		--namespace $(HELM_NAMESPACE) \
		--create-namespace \
		--set manager.image.repository=$${IMG%:*} \
		--set manager.image.tag=$${IMG##*:} \
		--wait=legacy \
		--timeout 5m \
		$(HELM_EXTRA_ARGS)

.PHONY: helm-uninstall
helm-uninstall: ## Uninstall the Helm release from the K8s cluster.
	$(HELM) uninstall $(HELM_RELEASE) --namespace $(HELM_NAMESPACE)

.PHONY: helm-status
helm-status: ## Show Helm release status.
	$(HELM) status $(HELM_RELEASE) --namespace $(HELM_NAMESPACE)

.PHONY: helm-history
helm-history: ## Show Helm release history.
	$(HELM) history $(HELM_RELEASE) --namespace $(HELM_NAMESPACE)

.PHONY: helm-rollback
helm-rollback: ## Rollback to previous Helm release.
	$(HELM) rollback $(HELM_RELEASE) --namespace $(HELM_NAMESPACE)
