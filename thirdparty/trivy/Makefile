PATH  := $(PATH):/usr/local/go/bin:$HOME/go/bin:
appname := trivy-cdxgen
sources := $(wildcard *.go rpmsqlite/*.go)
docker_cmd := docker

# Release binaries link only the parts of Trivy the wrapper can run. Trivy's
# core packages import its misconfiguration, vulnerability, Kubernetes and
# client/server stacks for a handful of constants and types, so a plain build
# links all of them. overlay/ holds small replacements for those packages;
# `go run ./overlay` writes a `go build -overlay` file that puts them in place
# of the vendored ones (Go refuses overlays inside GOMODCACHE, hence the
# vendoring). See README.md.
overlay := .overlay/overlay.json
slim := -mod=vendor -overlay=$(overlay)

# `version` prints the Trivy release this wrapper is built from, with a -cdx
# suffix: the binary is Trivy patched and slimmed, not Trivy itself. The
# release comes from go.mod, the one place it is pinned; build.ps1 and
# scripts/generate-metadata.js derive it the same way.
trivy_version := $(shell awk '$$1 == "github.com/aquasecurity/trivy" { sub(/^v/, "", $$2); print $$2 "-cdx"; exit }' go.mod)
ifeq ($(trivy_version),)
$(error go.mod does not require github.com/aquasecurity/trivy)
endif
ldflags := -s -w -X github.com/aquasecurity/trivy/pkg/version/app.ver=$(trivy_version)

build = CGO_ENABLED=0 GOOS=$(1) GOARCH=$(2) go build $(slim) -trimpath -buildvcs=false -ldflags "$(ldflags) -extldflags=-Wl,-z,now,-z,relro" -o build/$(appname)-$(1)-$(2)$(3)
sha = cd build && sha256sum $(appname)-$(1)-$(2)$(3) > $(appname)-$(1)-$(2)$(3).sha256
# go.mod names every module Trivy's build graph reaches, about four times what
# the slim binary links. prune-go-sbom.js keeps the modules the built binaries
# record in their build info, so the SBOM has to be generated before any of
# them is UPX-packed.
generate_sbom = cdxgen -t go -o build/sbom-trivy-postbuild.cdx.json && \
	node ../../scripts/prune-go-sbom.js build/sbom-trivy-postbuild.cdx.json build/$(appname)-*

.PHONY: all windows darwin linux linuxmusl sbom clean test modules fmt fmt-check lint local

all: windows linux linuxmusl darwin sbom

# The vendor directory and overlay are regenerated whenever the module
# requirements or the replacements change. A replacement whose target is gone
# from the vendored Trivy fails here, before anything is built.
$(overlay): go.mod go.sum $(shell find overlay -type f)
	go mod vendor
	go run ./overlay

# The tests run twice: against upstream Trivy, where they also check that the
# values in overlay/packages and the analyzer list still match upstream, and
# against the slim build that ships.
test: $(overlay)
	go test ./...
	go test $(slim) . ./overlay ./rpmsqlite

# Rewrites overlay/modules.txt, the list of modules the slim build links.
modules: $(overlay)
	UPDATE_MODULES=1 go test -count=1 -run TestLinkedModules ./overlay

# A host binary for local checks, built exactly like the release binaries.
local: $(overlay)
	CGO_ENABLED=0 go build $(slim) -trimpath -buildvcs=false -ldflags "$(ldflags)" -o build/$(appname)-local

# Only the wrapper's own sources: vendor/ and .overlay/ hold third-party code.
gofiles = *.go overlay rpmsqlite

fmt:
	gofmt -w $(gofiles)

fmt-check:
	@test -z "$$(gofmt -l $(gofiles))" || { echo "gofmt needed on: $$(gofmt -l $(gofiles))"; exit 1; }

lint: $(overlay)
	go vet ./...
	go vet $(slim) . ./overlay ./rpmsqlite

# `clean` is two lines on purpose: a target and its recipe on one line
# (`clean: rm -rf build/`) parses `rm` as a PREREQUISITE, and the target then
# has an empty recipe, so nothing is ever deleted.
clean:
	rm -rf build/ .overlay/ vendor/

##### LINUX BUILDS #####
linux: build/linux_amd64 build/linux_arm64 build/linux_arm build/linux_ppc64le build/linux_riscv64

linuxmusl: build/linuxmusl_amd64 build/linuxmusl_arm64

sbom:
	$(call generate_sbom)

build/linux_386: $(sources) $(overlay)
	$(call build,linux,386,)
	$(call sha,linux,386,)

build/linux_amd64: $(sources) $(overlay)
	$(call build,linux,amd64,)
	$(call sha,linux,amd64,)

build/linux_arm: $(sources) $(overlay)
	$(call build,linux,arm,)
	$(call sha,linux,arm,)

build/linux_arm64: $(sources) $(overlay)
	$(call build,linux,arm64,)
	$(call sha,linux,arm64,)

# CGO_ENABLED=0 makes the binary fully static, so the alpine container only
# supplies the musl environment the artifact is named for — the amd64
# container cross-compiles GOARCH=$* natively instead of emulating a foreign
# --platform, which turned an arm64 musl build into hours under qemu.
# The container runs as the invoking user so the volume-mounted outputs stay
# owned by that user on the host: as container root they arrive root-owned and
# the caller's chmod/upx on them fails with EPERM (build.sh stages build/*
# with `chmod +x`). HOME and GOPATH move to /tmp because the image's /root
# and /go are not writable by an unprivileged uid, and go refuses to build
# without a writable cache. GOTOOLCHAIN=auto lets Go download the release go.mod
# asks for when the image carries an older one; the image sets it to local.
build/linuxmusl_%: $(sources) $(overlay)
	$(docker_cmd) run --rm \
		--user "$(shell id -u):$(shell id -g)" \
		-e HOME=/tmp -e GOPATH=/tmp/go -e GOTOOLCHAIN=auto \
		-v "$(PWD)":/src \
		-w /src \
		golang:1.27-alpine \
		sh -c 'CGO_ENABLED=0 GOOS=linux GOARCH=$* go build $(slim) -trimpath -buildvcs=false -ldflags "$(ldflags) -extldflags=-Wl,-z,now,-z,relro" -o build/$(appname)-linuxmusl-$* && cd build && sha256sum $(appname)-linuxmusl-$* > $(appname)-linuxmusl-$*.sha256'

build/linux_ppc64le: $(sources) $(overlay)
	$(call build,linux,ppc64le,)
	$(call sha,linux,ppc64le,)

build/linux_riscv64: $(sources) $(overlay)
	$(call build,linux,riscv64,)
	$(call sha,linux,riscv64,)

##### DARWIN (MAC) BUILDS #####
darwin: build/darwin_amd64 build/darwin_arm64

build/darwin_amd64: $(sources) $(overlay)
	$(call build,darwin,amd64,)
	$(call sha,darwin,amd64,)

build/darwin_arm64: $(sources) $(overlay)
	$(call build,darwin,arm64,)
	$(call sha,darwin,arm64,)

##### WINDOWS BUILDS #####
windows: build/windows_amd64 build/windows_arm64

build/windows_386: $(sources) $(overlay)
	$(call build,windows,386,.exe)
	$(call sha,windows,386,.exe)

build/windows_amd64: $(sources) $(overlay)
	$(call build,windows,amd64,.exe)
	$(call sha,windows,amd64,.exe)

build/windows_arm64: $(sources) $(overlay)
	$(call build,windows,arm64,.exe)
	$(call sha,windows,arm64,.exe)
