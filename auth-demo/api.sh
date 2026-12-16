#!/bin/sh
set -eu
. ./.env
export DEMO_PASSWORD
exec dotnet run --project api --no-launch-profile -- "$@"
