.PHONY: bootstrap doctor up build deploy status logs audit test integration down pipeline approve vulnerable demo evidence harden verify reset ci-test
.NOTPARALLEL:
bootstrap:
	bash scripts/bootstrap.sh
doctor build deploy logs audit integration:
	python3 scripts/lab.py $@
up status pipeline approve vulnerable demo evidence harden verify reset down ci-test:
	python3 scripts/ci.py $@
test:
	python3 scripts/lab.py test
	python3 scripts/ci.py ci-test
