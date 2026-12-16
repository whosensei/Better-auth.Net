#!/bin/sh
set -eu
. ./.env
export DEMO_PASSWORD
# Parallel Playwright clients share the same proxy address.
export Security__Defaults__RequestLimit=1000 Security__Defaults__SensitiveRequestLimit=100
exec dotnet run --project api --no-launch-profile -p:SocialTests=true
