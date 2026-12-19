.PHONY: all clean build psl

all:
	@echo "Be specific, not lazy"

clean:
	rm -vf WebAuthnLinux-Extension.xpi

psl:
	python3 tools/update-public-suffixes.py

build: clean
	@test -s extension/js/public-suffixes.js || { echo "Missing extension/js/public-suffixes.js; run 'make psl'"; exit 1; }
	(cd extension && zip -r ../WebAuthnLinux-Extension.xpi .)
