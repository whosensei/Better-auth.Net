#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
umask 077
work=$(mktemp -d)
name=auth-interoperability-$$
cleanup() {
  docker stop "$name" >/dev/null 2>&1 || true
  python3 -c 'import shutil,sys; shutil.rmtree(sys.argv[1])' "$work"
}
trap cleanup EXIT
export AUTH_TEST_CERT="$work/tls.crt"
export AUTH_TEST_PASSWORD=$(openssl rand -hex 24)
export AUTH_TEST_SECRET=$(openssl rand -hex 32)
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost' \
  -keyout "$work/tls.key" -out "$AUTH_TEST_CERT" 2>/dev/null
python3 - "$work/realm.json" <<'PY'
import os,sys,json
user=lambda name:dict(username=name,email=name+'@example.test',enabled=True,emailVerified=True,
    firstName='Auth',lastName='Test',credentials=[dict(type='password',value=os.environ['AUTH_TEST_PASSWORD'],temporary=False)])
oidc=dict(clientId="auth-test",protocol="openid-connect",enabled=True,secret=os.environ['AUTH_TEST_SECRET'],
    redirectUris=[f"https://{slug}.example.test/api/auth/sso/callback/live" for slug in ("one","keycloak")],attributes={"pkce.code.challenge.method":"S256"})
acs="https://one.example.test/api/auth/sso/saml2/sp/acs/live-saml"
saml=dict(clientId="https://sp.example.test",protocol="saml",enabled=True,redirectUris=[acs,acs.replace("one.","keycloak.")],adminUrl=acs,
    attributes={"saml.client.signature":"false","saml.assertion.signature":"true","saml.server.signature":"true",
        "saml.signature.algorithm":"RSA_SHA256","saml.authnstatement":"true","saml.force.post.binding":"true","saml_name_id_format":"persistent"},
    protocolMappers=[dict(name="mail",protocol="saml",protocolMapper="saml-user-property-mapper",
        config={"user.attribute":"email","attribute.name":"email","attribute.nameformat":"Basic"})])
json.dump(dict(realm="auth",enabled=True,users=[user("live"),user("saml")],clients=[oidc,saml]),open(sys.argv[1],"w"))
PY
# Only the disposable container sees these fixtures. The parent directory stays private.
chmod 644 "$work"/*
docker run --rm -d --name "$name" -p 127.0.0.1::8443 \
  -v "$work/realm.json:/opt/keycloak/data/import/auth-realm.json:ro" \
  -v "$work/tls.crt:/tmp/tls.crt:ro" -v "$work/tls.key:/tmp/tls.key:ro" \
  quay.io/keycloak/keycloak:26.4.7@sha256:9409c59bdfb65dbffa20b11e6f18b8abb9281d480c7ca402f51ed3d5977e6007 start-dev --import-realm --https-certificate-file=/tmp/tls.crt \
  --https-certificate-key-file=/tmp/tls.key --http-enabled=false >/dev/null
port=$(docker port "$name" 8443/tcp | cut -d: -f2)
export AUTH_TEST_ISSUER="https://localhost:$port/realms/auth"
for i in $(seq 1 100); do
  if curl --cacert "$AUTH_TEST_CERT" -fs "$AUTH_TEST_ISSUER/.well-known/openid-configuration" >/dev/null; then
    if [ "${1:-}" = "--release" ]; then
      sh tests/verify.sh
    else
      dotnet test tests/Auth.IntegrationTests --no-restore --filter FullyQualifiedName~KeycloakInterop
    fi
    exit $?
  fi
  sleep 1
done
echo "Keycloak did not become ready" >&2
exit 1
