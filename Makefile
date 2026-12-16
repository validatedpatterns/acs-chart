.PHONY: test helm-lint helm-unittest format-check package helm-docs

helm-lint:
	helm lint . --strict
	@for profile in examples/*.yaml; do helm lint . --strict -f "$$profile" || exit 1; done

helm-unittest:
	python3 -m unittest discover -s tests -p 'test_*.py'

format-check:
	ruff check files/scripts tests scripts
	ruff format --check files/scripts tests scripts

test: helm-lint helm-unittest format-check

package: test
	helm package .

helm-docs:
	helm-docs --chart-search-root .
