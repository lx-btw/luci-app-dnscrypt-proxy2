#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
scripts/headers.sh
node tests/stamps.cjs
c++ -std=c++17 -O1 -Wall -Wextra -Ibuild/include src/config.cpp tests/config.cpp -o build/config-test
build/config-test
