#!/bin/sh
set -eu
umask 077
if [ ! -f .env ]; then
  echo "DEMO_PASSWORD=Aa9_$(openssl rand -hex 22)" > .env
fi
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=studio.example.test \
  -addext 'subjectAltName=DNS:studio.example.test' -keyout demo.key -out demo.crt
docker compose up -d --wait
