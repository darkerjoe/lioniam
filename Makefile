SHELL := /bin/sh
GO ?= go
PNPM ?= pnpm
GOPRIVATE ?= github.com/darkerjoe/*

.PHONY: test vet build backend-check web-install web-typecheck web-build web-dev-auth web-dev-admin migrate-up migrate-down run run-worker ci

test:
	GOPRIVATE=$(GOPRIVATE) $(GO) test ./...

vet:
	GOPRIVATE=$(GOPRIVATE) $(GO) vet ./...

build:
	GOPRIVATE=$(GOPRIVATE) $(GO) build ./...

backend-check: test vet build

web-install:
	cd web && $(PNPM) install

web-typecheck:
	cd web && $(PNPM) -r typecheck

web-build:
	cd web && $(PNPM) -r build

web-dev-auth:
	cd web && $(PNPM) --filter @lioniam/auth dev

web-dev-admin:
	cd web && $(PNPM) --filter @lioniam/admin dev

migrate-up:
	GOPRIVATE=$(GOPRIVATE) $(GO) run ./cmd/lioniam-migrate -action up

migrate-down:
	GOPRIVATE=$(GOPRIVATE) $(GO) run ./cmd/lioniam-migrate -action down

run:
	GOPRIVATE=$(GOPRIVATE) $(GO) run ./cmd/lioniam

run-worker:
	GOPRIVATE=$(GOPRIVATE) $(GO) run ./cmd/lioniam-worker

ci: backend-check
	cd web && $(PNPM) install --frozen-lockfile
	cd web && $(PNPM) -r typecheck
	cd web && $(PNPM) -r build
