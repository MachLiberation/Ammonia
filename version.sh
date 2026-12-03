#!/bin/sh
# Prints the Ammonia version, e.g. "1.6.3" on a release tag or
# "1.6.3-2-gabc1234" for a build after it. Single source of truth for
# CMakeLists.txt (compiled into libopener) and package.sh (pkg receipt, VERSION file).
#
# Override with AMMONIA_VERSION=x.y.z. Without git or a v* tag it prints 0.0.0.
if [ -n "$AMMONIA_VERSION" ]; then
    echo "$AMMONIA_VERSION"
    exit 0
fi

cd "$(dirname "$0")" || exit 1
v=$(git describe --tags --match 'v[0-9]*' 2>/dev/null)
if [ -n "$v" ]; then
    echo "${v#v}"
else
    echo "0.0.0"
fi
