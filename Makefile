# Copyright The Kubernetes Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

IMAGE_REPO ?= registry.k8s.io/in-memory-node-liveness-detector/in-memory-node-liveness-detector
IMAGE_TAG ?= v0.1.0
IMG ?= $(IMAGE_REPO):$(IMAGE_TAG)

LOCALBIN ?= $(shell pwd)/bin
ENVTEST_K8S_VERSION ?= latest

.PHONY: all build image test test-integration fmt verify lint clean

all: verify test build

build:
	@mkdir -p $(LOCALBIN)
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(LOCALBIN)/detector ./cmd/detector
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(LOCALBIN)/agent ./cmd/agent

image:
	docker build -t $(IMG) .

test:
	go test -race -v ./...

test-integration:
	@mkdir -p $(LOCALBIN)
	@if [ -z "$(KUBEBUILDER_ASSETS)" ]; then \
		if [ -d "$(LOCALBIN)/k8s" ] && [ -n "$$(find $(LOCALBIN)/k8s -maxdepth 2 -name kube-apiserver -print -quit)" ]; then \
			ASSETS="$$(dirname "$$(find $(LOCALBIN)/k8s -maxdepth 2 -name kube-apiserver -print -quit)")"; \
		else \
			ASSETS=$$(GOBIN=$(LOCALBIN) go run sigs.k8s.io/controller-runtime/tools/setup-envtest@latest use $(ENVTEST_K8S_VERSION) --bin-dir $(LOCALBIN) -p path); \
		fi; \
		KUBEBUILDER_ASSETS="$$ASSETS" go test -tags=integration -race -v -timeout=180s ./test/integration/...; \
	else \
		KUBEBUILDER_ASSETS="$(KUBEBUILDER_ASSETS)" go test -tags=integration -race -v -timeout=180s ./test/integration/...; \
	fi

fmt:
	@for d in cmd pkg test; do [ -d $$d ] && gofmt -s -w $$d; done; true

verify:
	./hack/verify-boilerplate.sh
	./hack/verify-gofmt.sh
	@if [ -n "$$(go list ./... 2>/dev/null)" ]; then go vet ./...; fi

lint:
	golangci-lint run ./...
	@if [ -d test/integration ]; then golangci-lint run --build-tags=integration ./test/integration/...; fi

clean:
	rm -rf $(LOCALBIN)/detector $(LOCALBIN)/agent
