#!/bin/sh
# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0

# A Git worktree's .git file points to the main repository's Git directory on
# the host, which is outside the workspace mount. Expose the mounted copy at the
# host path so that Git commands work in the container.

set -eu

workspace=$1
mounted_common_dir=$2

# Other worktrees of the repository are not mounted, so they look stale from
# here. Keep automatic garbage collection from pruning them on the host.
git -C / config --system gc.worktreePruneExpire never

git_file="$workspace/.git"
if [ ! -f "$git_file" ]; then
    exit 0
fi

gitdir=$(sed -n 's/^gitdir: //p' "$git_file")
case $gitdir in
    /*) ;;
    *) gitdir="$workspace/$gitdir" ;;
esac

# The worktree's Git directory is <common dir>/worktrees/<name>.
common_dir=$(dirname "$(dirname "$gitdir")")
if [ -e "$common_dir" ]; then
    exit 0
fi

mkdir -p "$(dirname "$common_dir")"
ln -s "$mounted_common_dir" "$common_dir"
