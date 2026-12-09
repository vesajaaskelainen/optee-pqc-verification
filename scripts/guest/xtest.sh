#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Guest side: run the xtest cases named in /mnt/host/pqc-share/xtest-args
# (e.g. "pkcs11_1031"), or the whole suite when the file is missing.
args=$(cat /mnt/host/pqc-share/xtest-args 2>/dev/null)
xtest $args
