# OWASP Top 10 lab — local-only convenience targets.
# All commands are reversible and bound to 127.0.0.1.

NODE_DIR   := labs-node
PY_DIR     := labs-python
HUB_PORT   := 8080
NODE_PORT  := 3000
PY_PORT    := 5000

.PHONY: help setup setup-node setup-python reset reset-node reset-python \
        start start-node start-python start-hub stop \
        test test-exploits clean clean-data clean-deps

help:                       ## Show this help.
	@awk 'BEGIN{FS=":.*?## "} /^[a-zA-Z_-]+:.*?## / {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

# ---- setup ------------------------------------------------------------
setup: setup-node setup-python  ## Install deps for both stacks.

setup-node:                 ## npm install + seed Node lab DB.
	cd $(NODE_DIR) && npm install && npm run seed

setup-python:               ## Create venv, install deps, seed Python lab DB.
	cd $(PY_DIR) && python3 -m venv .venv && \
	  .venv/bin/pip install -q -r requirements.txt && \
	  .venv/bin/python seed.py

# ---- reset ------------------------------------------------------------
reset: reset-node reset-python  ## Reseed both lab DBs (wipes test data + voucher state).

reset-node:
	cd $(NODE_DIR) && rm -f data/app.db data/app.log && npm run seed

reset-python:
	cd $(PY_DIR) && rm -f data/app.db data/app.log && .venv/bin/python seed.py

# ---- run --------------------------------------------------------------
start: start-hub start-node start-python  ## Start hub + both labs in the background.
	@echo
	@echo "Hub:        http://127.0.0.1:$(HUB_PORT)/hub/"
	@echo "Node lab:   http://127.0.0.1:$(NODE_PORT)/"
	@echo "Python lab: http://127.0.0.1:$(PY_PORT)/"
	@echo "Stop with:  make stop"

start-hub:
	@nohup python3 -m http.server $(HUB_PORT) --bind 127.0.0.1 \
	  </dev/null >/tmp/owasp-hub.log 2>&1 & echo $$! > /tmp/owasp-hub.pid
	@sleep 0.3 && echo "hub PID=$$(cat /tmp/owasp-hub.pid)"

start-node:
	@cd $(NODE_DIR) && nohup node server.js \
	  </dev/null >/tmp/owasp-node.log 2>&1 & echo $$! > /tmp/owasp-node.pid
	@sleep 0.5 && echo "node PID=$$(cat /tmp/owasp-node.pid)"

start-python:
	@cd $(PY_DIR) && nohup .venv/bin/python app.py \
	  </dev/null >/tmp/owasp-py.log 2>&1 & echo $$! > /tmp/owasp-py.pid
	@sleep 0.5 && echo "python PID=$$(cat /tmp/owasp-py.pid)"

stop:                       ## Stop background servers started via `make start`.
	-@for f in /tmp/owasp-hub.pid /tmp/owasp-node.pid /tmp/owasp-py.pid; do \
	  if [ -f $$f ]; then kill $$(cat $$f) 2>/dev/null || true; rm -f $$f; fi; \
	done
	@echo "stopped"

# ---- tests ------------------------------------------------------------
test: test-exploits         ## Alias for test-exploits.

test-exploits:              ## Run the exploit regression suite against both stacks.
	@bash tools/test-exploits.sh

# ---- cleanup ----------------------------------------------------------
clean: clean-data           ## Remove generated data (DBs, logs, cookies).

clean-data:
	rm -f $(NODE_DIR)/data/app.db $(NODE_DIR)/data/app.log
	rm -f $(PY_DIR)/data/app.db   $(PY_DIR)/data/app.log
	rm -f /tmp/owasp-cookie-*.txt

clean-deps: clean-data      ## Also remove node_modules and Python venv.
	rm -rf $(NODE_DIR)/node_modules
	rm -rf $(PY_DIR)/.venv
