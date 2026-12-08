TEST?=./...
HOSTNAME=registry.terraform.io
NAMESPACE=adam-tylr
NAME=oras
BINARY=terraform-provider-${NAME}
VERSION=0.1.0
OS_ARCH=$(shell go env GOOS)_$(shell go env GOARCH)

default: install

build:
	go build -o ${BINARY}

install: build
	mkdir -p ~/.terraform.d/plugins/${HOSTNAME}/${NAMESPACE}/${NAME}/${VERSION}/${OS_ARCH}
	mv ${BINARY} ~/.terraform.d/plugins/${HOSTNAME}/${NAMESPACE}/${NAME}/${VERSION}/${OS_ARCH}

fmt:
	gofmt -s -w .
	terraform fmt -recursive ./examples/

vet:
	go vet ./...

lint:
	golangci-lint run

test:
	go test -v -cover $(TEST)

testacc:
	TF_ACC=1 go test -v $(TEST) -timeout 120m

generate:
	go generate ./...

.PHONY: default build install fmt vet lint test testacc generate
