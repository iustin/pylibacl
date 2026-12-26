PYTHON        = python3
SPHINXOPTS    = -W
SPHINXBUILD   = $(PYTHON) -m sphinx
MYPY          = $(PYTHON) -m mypy
STUBTEST      = $(PYTHON) -m mypy.stubtest
DOCDIR        = doc
DOCHTML       = $(DOCDIR)/html
DOCTREES      = $(DOCDIR)/doctrees
ALLSPHINXOPTS = -d $(DOCTREES) $(SPHINXOPTS) $(DOCDIR)
VERSION       = 0.8.0
FULLVER       = pylibacl-$(VERSION)
DISTFILE      = $(FULLVER).tar.gz

MODNAME = posix1e.so
DOCFILES = doc/index.rst doc/module.rst doc/implementation.rst doc/news.md \
	doc/readme.md doc/contributing.md doc/security.md doc/conf.py

all: doc test

$(MODNAME): acl.c
	$(PYTHON) ./setup.py build_ext --inplace

$(DOCHTML)/index.html: $(MODNAME) $(DOCFILES) acl.c
	$(SPHINXBUILD) -b html $(ALLSPHINXOPTS) $(DOCHTML)
	touch $@

doc: $(DOCHTML)/index.html

dist:
	fakeroot $(PYTHON) -m build --sdist --no-isolation

distcheck: dist
	set -e; \
	TDIR=$$(mktemp -d) && \
	trap "rm -rf $$TDIR" EXIT; \
	tar xzf dist/$(DISTFILE) -C $$TDIR && \
	(cd $$TDIR/$(FULLVER) && $(MAKE) doc && $(MAKE) fast-test module-doctests typing-test && $(MAKE) test && $(MAKE) dist) && \
	echo "All good, you can upload $(DISTFILE)!"

test:
	@set -e; \
	for ver in 3.9 3.10 3.11 3.12 3.13 3.14 3.15 3.16; do \
	  for flavour in "" "-dbg"; do \
	    if type python$$ver$$flavour >/dev/null; then \
	      echo Testing with python$$ver$$flavour; \
	      python$$ver$$flavour ./setup.py build_ext -i; \
	      python$$ver$$flavour -m pytest tests ;\
	    fi; \
	  done; \
	done; \
	for pp in pypy3; do \
	  if type $$pp >/dev/null; then \
	    echo Testing with $$pp; \
	    $$pp ./setup.py build_ext -i; \
	    $$pp -m pytest tests; \
	  fi; \
	done

fast-test:
	$(PYTHON) setup.py build_ext -i
	$(PYTHON) -m pytest tests
	$(PYTHON) -m doctest README.md

module-doctests: $(MODNAME)
	$(PYTHON) -c 'import doctest, sys, posix1e; sys.exit(doctest.testmod(m=posix1e).failed)'

typing-test: $(MODNAME)
	$(PYTHON) -c 'import ast; ast.parse(open("posix1e-stubs/__init__.pyi").read(), feature_version=(3, 9))'
	PYTHONPATH=. $(STUBTEST) posix1e
	PYTHONPATH=. $(MYPY) --cache-dir=/dev/null --strict --warn-unused-ignores --python-version 3.10 tests/typing_check.py
	PYTHONPATH=. $(MYPY) --cache-dir=/dev/null --strict --warn-unused-ignores tests/typing_check.py

ci:
	while inotifywait -e CLOSE_WRITE tests/test_*.py; do \
	  python3 -m pytest tests; \
	done

coverage:
	$(MAKE) clean
	$(MAKE) test CFLAGS="-coverage"
	lcov --capture --no-external --directory . --output-file coverage.info
	genhtml coverage.info --output-directory out

clean:
	rm -rf $(DOCHTML) $(DOCTREES)
	rm -f $(MODNAME)
	rm -f *.so
	rm -rf build pylibacl.egg-info

types:
	PYTHONPATH=. $(MYPY) --check-untyped-defs --warn-incomplete-stub tests/test_acls.py

.PHONY: doc test fast-test module-doctests typing-test clean dist distcheck coverage ci types
