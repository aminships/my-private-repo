SHELL := /bin/bash
DEVCONTAINER_DIR := .devcontainer
SHELL_SCRIPTS := $(wildcard $(DEVCONTAINER_DIR)/*.sh)
SLOT_COUNTRIES ?= JP,KR,AU
TCP443_POLICY ?= prefer
SLOT_PY := PYTHONPATH=$(DEVCONTAINER_DIR) python3 -m vpnslots --countries $(SLOT_COUNTRIES) --tcp443-policy $(TCP443_POLICY)

.DEFAULT_GOAL := help
.PHONY: help lint test start run stop verify links status logs build slots-render slots-probe slots-run slots-status slots-verify slots-livecheck slots-links enhanced-render enhanced-apply enhanced-links enhanced-status enhanced-verify enhanced-subscription-url

help:
	@printf '%s\n' 'Targets:'
	@printf '  make %-17s %s\n' \
		'lint' 'Check script syntax, ShellCheck, Python compilation and devcontainer JSON' \
		'test' 'Run unit and isolated integration tests' \
		'start' 'Run the idempotent auto-start/ensure entry point' \
		'run' 'Alias for start (bootstrap.sh)' \
		'stop' 'Stop supervision and all node processes' \
		'verify' 'Run public end-to-end checks for the direct node and every slot' \
		'links' 'Print ALL-LINKS.txt (raw VLESS URIs only)' \
		'status' 'Show direct node, slot and link status' \
		'logs' 'Print recent supervisor, ingress and direct logs' \
		'build' 'Build the devcontainer image' \
		'slots-render' 'Render and validate the multi-slot Xray config' \
		'slots-probe' 'Run the measured TCP/handshake/throughput prober' \
		'slots-run' 'Run slot state machines in the foreground' \
		'slots-status' 'Show per-slot state and recovery metrics' \
		'slots-verify' 'Run slot isolation and state-machine checks' \
		'slots-livecheck' 'Check public VLESS and UDP DNS per slot' \
		'slots-links' 'Refresh ALL-LINKS.txt from current slot state' \
		'enhanced-render' 'Render and validate isolated enhanced Xray config/links' \
		'enhanced-apply' 'Start enhanced Xray stack plus srv.us/cloudflared/tunnl.gg public tunnels' \
		'enhanced-links' 'Refresh ENHANCED-LINKS/.json, ENHANCED-PUBLIC-LINKS.txt and per-provider artifacts' \
		'enhanced-status' 'Show enhanced/public tunnel status' \
		'enhanced-verify' 'Verify enhanced isolation, public links and loopback smoke' \
		'enhanced-subscription-url' 'Print private srv.us subscription URLs (SUB_ROTATE=<view> to rotate)'

lint:
	@for f in $(SHELL_SCRIPTS); do bash -n "$$f"; done
	@if command -v shellcheck >/dev/null 2>&1; then shellcheck --severity=warning $(SHELL_SCRIPTS); else echo 'shellcheck not installed; skipped' >&2; fi
	@if [ -d $(DEVCONTAINER_DIR)/vpnslots ] && [ -d tests ]; then python3 -W error -m compileall -q -f $(DEVCONTAINER_DIR)/vpnslots tests; fi
	@jq -e . $(DEVCONTAINER_DIR)/devcontainer.json >/dev/null
	@echo 'lint: ok'

test:
	PYTHONPATH=$(DEVCONTAINER_DIR) python3 -m unittest discover -s tests -t . -v

start:
	bash $(DEVCONTAINER_DIR)/bootstrap.sh

run: start

stop:
	$(SLOT_PY) stop

verify:
	bash $(DEVCONTAINER_DIR)/verify.sh

links:
	@test -f ALL-LINKS.txt && cat ALL-LINKS.txt || { echo 'ALL-LINKS.txt not generated yet' >&2; exit 1; }

status:
	@$(SLOT_PY) status

logs:
	@tail -n 40 /var/lib/vpn-slots/supervisor.log /var/lib/vpn-slots/xray.log \
		.node-state/xray.log 2>/dev/null || true

slots-render:
	$(SLOT_PY) render

slots-probe:
	$(SLOT_PY) probe

slots-run:
	$(SLOT_PY) run

slots-status:
	$(SLOT_PY) status

slots-verify:
	$(SLOT_PY) verify

slots-livecheck:
	$(SLOT_PY) livecheck

slots-links:
	$(SLOT_PY) links

enhanced-render:
	$(SLOT_PY) enhanced-render

enhanced-apply:
	$(SLOT_PY) enhanced-apply

enhanced-links:
	$(SLOT_PY) enhanced-links

enhanced-status:
	$(SLOT_PY) enhanced-status

enhanced-verify:
	$(SLOT_PY) enhanced-verify --smoke

enhanced-subscription-url:
	$(SLOT_PY) enhanced-subscription-url $(if $(SUB_ROTATE),--rotate $(SUB_ROTATE),)

build:
	docker build -t srvus-vless-node:dev $(DEVCONTAINER_DIR)
