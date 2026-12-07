# Local helpers. `make` on its own prints this list.
PORT ?= 8000

.PHONY: help serve build statements clean

help:  ## Show the available commands
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F ':.*## ' '{printf "  make %-12s %s\n", $$1, $$2}'

serve: site/manifest.json  ## Serve the site at http://localhost:8000 (PORT=9000 to change)
	@echo "Open http://localhost:$(PORT)  (Ctrl+C to stop)"
	@python3 -m http.server $(PORT) --directory site

build:  ## Build and run every solution, refresh the traces in site/
	python3 build.py

statements:  ## Re-download the challenge statements from cryptopals.com
	for s in 1 2 3 4 5 6 7 8; do python3 fetch_challenges.py --set $$s; done

clean:  ## Remove build outputs and generated traces
	rm -rf .build solutions/rust/target site/traces site/manifest.json

# The site needs traces; build them on first use.
site/manifest.json:
	python3 build.py
