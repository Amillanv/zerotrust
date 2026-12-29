#!/bin/sh
# The status is 0 only if Docker answers and no box is there.
docker=/usr/bin/docker
[ -x "$docker" ] || docker=/usr/local/bin/docker
"$docker" rm -f zerotrust-box >/dev/null 2>&1
test -z "$("$docker" ps -aq --filter name=^zerotrust-box$)" && "$docker" version >/dev/null 2>&1
