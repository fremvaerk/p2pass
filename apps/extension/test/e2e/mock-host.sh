#!/bin/sh
# The `path` of the test's native messaging host manifest (`fixtures.ts`). Chrome starts it with
# the caller's origin as the argument; it runs the mock host with the Node of the test run
# (`P2PASS_MOCK_NODE`), not the first `node` on the PATH.
exec "${P2PASS_MOCK_NODE:-node}" "$(dirname "$0")/mock-host.mjs" "$@"
