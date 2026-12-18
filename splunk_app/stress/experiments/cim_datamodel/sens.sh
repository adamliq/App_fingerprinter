#!/usr/bin/env bash
# Sensitivity: generator --noise 0.5 (10x the stress test's statistics/start-log share).
# The generator's RNG stream changes with --noise, so it needs its own control.
T=${T:-$(cd "$(dirname "$0")" && pwd)}
GEN_EXTRA="--noise 0.5" $T/run_variant_gen.sh $1 "${2:-}"
