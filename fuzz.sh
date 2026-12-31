#!/bin/bash
# fuzz.sh SEED [--count N] [--minutes M] [--forget 2,5] : transactions nobody wrote, in the same closed container as run.sh
PROGRAM=fuzz.py exec "$(dirname "$0")/run.sh" "$@"
