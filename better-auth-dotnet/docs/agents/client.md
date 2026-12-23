# Build a login screen

If you are starting with a backend, first [map the tenant routes](integration.md). Use the same browser origin for the page and API. A different port counts as a different origin. The host checks HTTPS and compares a supplied Origin with the request host and port.

## Submit the login form

Run this example on the tenant HTTPS origin. First create a user through the [platform API](administration.md) or use a workspace with public registration. Pass the email and password from your form.

```js
async function auth(path, body) {
  const response = await fetch('/api/auth/' + path, {
    method: body === undefined ? 'GET' : 'POST',
    credentials: 'same-origin',
    ...(body === undefined ? {} : {
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    })
  });
  if (!response.ok) throw new Error(path + ' failed (' + response.status + ')');
  const text = await response.text();
  return text ? JSON.parse(text) : null;
}

async function login(email, password) {
  const options = await auth('options');
  if (!options.allowPassword) return { step: 'choose-provider' };
  const result = await auth('sign-in/email', { email, password });
  if (result?.verificationRequired) return { step: 'verify-email', result };
  if (result?.twoFactorRequired) return { step: 'challenge', result };
  const session = await auth('get-session');
  return session ? { step: 'signed-in', session } : { step: 'check-account' };
}
```

Show sign-up when `allowRegistration` is true. Submit `auth('sign-up/email', { name, email, password })`. An invitation has its own [acceptance flow](administration.md). Follow the [MFA challenge](mfa.md) before loading private data.

## Load a protected resource

After login, call the account route from [the integration walkthrough](integration.md). A successful sign-in on the sample server uses `/account` instead. Handle a missing session separately from a permissions denial.

```js
async function loadAccount() {
  const response = await fetch('/api/me', { cache: 'no-store' });
  if (response.status === 401) return { step: 'sign-in' };
  if (response.status === 403) return { step: 'access-denied' };
  if (!response.ok) throw new Error('Failed to load account');
  return { step: 'ready', account: await response.json() };
}
```

For a browser app behind a proxy, forward the incoming cookie to the trusted API and relay each Set-Cookie response separately. Keep account responses out of shared caches. A login can succeed on the server while the next request fails if the proxy drops either direction.

## Verify sign-out

```js
await auth('sign-out', {});
const session = await auth('get-session');
if (session !== null) throw new Error('Session still active');
```

Use the browser cookie jar across requests. Keep the platform console on its own origin. For a protected application endpoint such as `/account`, call the endpoint directly without the auth prefix.
