#!/bin/sh
# Host packages needed for the OP-TEE qemu_v8 build and the PQC host harness
# (Ubuntu 26.04; Debian 13 on the build machine), and for the tools:
# codespell for checkpatch, poppler-utils (pdftotext) for the specification
# texts of scripts/pkcs11-mechanisms.py and scripts/gp-compare.
set -e
sudo apt-get install -y \
	acpica-tools bison ccache device-tree-compiler e2tools expect flex \
	libgnutls28-dev libattr1-dev libcap-ng-dev libfdt-dev libgmp3-dev \
	libmpc-dev libslirp-dev libssl-dev mtools ninja-build meson \
	python3-pyelftools python3-tomli python-is-python3 swig xsltproc \
	valgrind codespell poppler-utils
