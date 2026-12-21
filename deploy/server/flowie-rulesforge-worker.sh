#!/bin/sh
set -eu

# Flowie stages the provider outside the SDK, so its relative RUNPATH no longer reaches lib/.
export LD_LIBRARY_PATH=/opt/rulesforge/lib
exec /opt/rulesforge/bin/rulesforge_stream_worker "$@"
