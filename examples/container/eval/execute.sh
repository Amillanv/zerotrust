#!/bin/sh
# Only the inputs and the submission go into the box. The labels do not.
# zerotrust gives this script no PATH. Docker is at one of these two places.
docker=/usr/bin/docker
[ -x "$docker" ] || docker=/usr/local/bin/docker
exec "$docker" run --rm --pull never --name zerotrust-box --network none --read-only \
  --cap-drop ALL --security-opt no-new-privileges --user "$(/usr/bin/id -u):$(/usr/bin/id -g)" \
  --memory 512m --pids-limit 128 --tmpfs /tmp \
  --mount "type=bind,src=$PWD/data/inputs,dst=/work/inputs,readonly" \
  --mount "type=bind,src=$PWD/candidate,dst=/work/candidate,readonly" \
  --mount "type=bind,src=$PWD/outputs,dst=/work/outputs" \
  --workdir /work \
  busybox@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028 \
  /bin/busybox sh candidate/run.sh
