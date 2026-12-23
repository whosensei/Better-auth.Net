# Studio authentication demo

This temporary project consumes the sibling C# library through api/Demo.csproj. The Next.js server forwards requests to the local HTTPS API using a validated workspace subdomain or the reserved admin host. The API uses the library's ASP.NET Core authentication scheme to protect /api/me. The browser receives an HttpOnly cookie. This sample seeds one tenant in its own StudioDemo database on local SQL Server.

## Start locally

Use .NET 10, Docker Compose, OpenSSL 3, Node.js and pnpm. In auth-demo run the following once, or repeat to refresh the 30-day certificate while both servers are stopped.

```sh
sh setup.sh
sh api.sh
```

In a second terminal from auth-demo/web run

```sh
pnpm install --frozen-lockfile
pnpm build
pnpm start
```

Open http://localhost:3210 in Chrome and choose Create account. The local browser origin is fixed to port 3210. The backend listens on loopback port 7249. SQL Server uses loopback port 15439.

Run `pnpm test` in web with both servers running and Chrome installed. Each test registers a new random test user. Use Ctrl+C to stop each server and `docker compose stop` in auth-demo to stop SQL Server while retaining its data. For subsequent starts run `docker compose start`, `sh api.sh` and `pnpm start` in web.

The demo registers StudioPermissionProvider as an application-owned permission provider. Its example member group grants project view, create and edit, report viewing and no billing access. The account page shows the effective grants. Playwright checks the protected reports and billing endpoints and verifies access after sign-out.

## Optional Redis counters and read caches

The API uses SQL Server by default. Supply `ConnectionStrings__Redis` to the API to use [Redis counters](../better-auth-dotnet/docs/security.md#optional-redis-counters) for rate limits and password lockouts under the `studio:auth` prefix. Use a separate Redis database for isolated tests. The API applies the SessionProfileVersion migration at startup even without Redis. No web configuration is required.

With Redis configured, set `Redis__CacheTenants=true` and/or `Redis__CacheSessions=true` to enable [protected read caches](../better-auth-dotnet/docs/security.md#optional-redis-read-caches). Both are off by default. Use `Redis__UseCounters=false` to keep counters in SQL. A cache outage falls back to SQL reads. Redis counter outages deny affected requests.

The API also accepts `Redis__CacheApiKeys=true`, `Redis__CachePermissions=true` and `Redis__CacheTemporaryState=true`. These options default to off. Studio derives a revision from its fixed permission definitions. A database-backed application must read a current revision on every check. Set `Session__LastSeenMinutes=5` to reduce activity writes independently of Redis. The default is one minute.

## Platform administration

Open [Platform administration](http://admin.localhost:3210/) in Chrome. For a new local StudioDemo database, create the first admin from the auth-demo directory. The following zsh commands prompt for the password without displaying it. Use 15 to 128 characters. The bootstrap command exits after creating the admin. Keep the regular API and web servers running for the browser.

```zsh
read "adminEmail?Local administrator email — "
read -s "adminPassword?Local administrator password — "
Bootstrap__Email="$adminEmail" Bootstrap__Password="$adminPassword" sh api.sh bootstrap-admin
unset adminEmail adminPassword
```

1. Sign in on admin.localhost and create a workspace, for example northwind. The UI starts new workspaces in invitation-only mode.
2. Choose **Invitations**, enter the recipient and choose the user category. The local sender writes the message under api/.test-inbox using the workspace slug and Invitation purpose.
3. Use **Open workspace** to visit http://northwind.localhost:3210 and choose **Accept invitation**. Paste the Token value, enter a name and password and complete any required MFA.
4. Use **Users** for provisioning, suspension and revocation. Use **Settings** for sign-in policies and tenant suspension. The bundled demo configures social credentials only for Studio. Other tenants can use passwords until the host configures their providers.

For automated tests use the isolated test server described below. The administration fixture creates a random test administrator only in StudioSocialTests. Its credentials stay in the ignored local test inbox. Keep test builds and this directory private.

## Credential testing

Studio uses optional verification. Create an account and choose Verify email, Change password or Change email. Forgot password is on the sign-in screen. LocalTestInbox writes the latest message per address and purpose under `api/.test-inbox/`. Copy the Token value from the corresponding JSON file into the email code field. Playwright reads and removes the messages for its own random accounts. No external email is sent.

## Device testing

Studio enables AddAuthMultiSession. Choose **Switch accounts** and **Add account** to sign in or register another workspace member in this browser. Switching affects all tabs on this host. Removing the current account activates the first remaining account. **Sign out** ends every listed session in this browser. A sixth account replaces the oldest saved session.

Sign in with the same account in two separate browser profiles. Select Manage devices to view active sessions, renew the current cookie or sign out a specific session, all other sessions or every session. The Studio demo exercises cookie authentication. Studio also enables the ES256 JWT plugin for the studio-api audience. GET `/api/auth/jwks` returns public keys and GET `/api/auth/token` requires sign-in. The API applies JwtSigningKeys at startup. Run `pnpm test tests/jwt.spec.ts` to check Node verification and sign-out. Keep the token out of logs and browser storage. Studio continues to authenticate /api/me using the session cookie.

## Two-step verification

Create an account and open **Two-step verification**. Confirm your password, scan the setup QR code and enter a fresh authenticator code. Save the eight recovery codes. Return to Two-step verification to display the QR code again, replace all recovery codes or test verification in the current session. Sign out and wait for the next code to sign in. Studio allows seven days of device trust. Use **Forget trusted devices** to require a code again.

To try both methods, verify the address and enroll an authenticator. Sign out and sign in again. Select **Send a code to my email** or enter an authenticator code. Choose **Use authenticator app** to switch back. Email-only enrollment leaves the authenticator unconfigured.

For email setup, verify the address first. The demo writes codes to the local api/.test-inbox directory for Playwright. It sends no real email. The C# plugin handles enrollment, challenges, sessions and recovery. The Next.js routes forward requests and display results.

## Google and Microsoft login

The regular demo hides providers without credentials. Register `http://localhost:3210/auth/callback` as a web redirect URI. Supply server environment variables before starting `sh api.sh`. Keep secrets out of frontend variables and source control.

| Provider | Server environment variables |
| --- | --- |
| Generic OAuth via Keycloak | Social__Keycloak__Issuer, Social__Keycloak__ClientId, Social__Keycloak__ClientSecret |
| Google | Social__Google__ClientId, Social__Google__ClientSecret |
| Microsoft Entra | Social__Microsoft__ClientId, Social__Microsoft__ClientSecret, Social__Microsoft__DirectoryId |

For Keycloak use the HTTPS realm issuer, register the exact callback and enable the authorization code flow. Studio requires local mailbox confirmation and MFA by default. Use **Generic OAuth login** in the tenant settings to disable generic clients together. The isolated social test host adds Workspace Identity, which exercises form POST, MFA and switching accounts.

Microsoft requires an email claim for new users. The demo delivers mailbox confirmation codes to api/.test-inbox using the SocialRegistration purpose. Existing password users can verify their address and choose **Link a sign-in provider**. The demo requires local MFA for both providers.

### Automated browser tests

Stop the regular API first. From auth-demo run `sh social-tests.sh` to build a test-only API with simulated backchannel responses and the separate StudioSocialTests database. Keep the web server running on localhost:3210. From web run `SOCIAL_TESTS=1 pnpm test`. Playwright intercepts provider authorization navigation. The test API validates the resulting code through a local handler that checks PKCE and issues signed test tokens. Never deploy this test build. Stop the test server and run `sh api.sh` to restore normal operation.

## Security tests

Open a workspace’s **Settings** to manage expiry, lockout, rate limits, screening, session and JWT lifetimes, trusted-device duration and MFA recovery. The demo uses GetRequestSessionAsync in /api/me to display the already authenticated session. SQL Server persists the policy per workspace. The demo enables [Auth.Security](../better-auth-dotnet/docs/security.md). The local blocklist is active. Host defaults for optional online screening use `Security__Defaults__CheckPwnedPasswords=true` and independently `Security__Platform__CheckPwnedPasswords=true`. Run `pnpm test security.spec.ts` in web against the normal demo. The isolated social test host raises the shared loopback request limits for parallel browser tests and retains the default account and delivery limits.

## Audit dashboard

Sign in at [Platform administration](http://admin.localhost:3210/). Choose **Audit history** from Workspaces for global activity or open a workspace first for a scoped view. Users and invitations also offer **View history**. Select **Login history** to isolate issued sessions. Expand a row for attribution, change details and trace ID. Revoking sessions requires confirmation and invalidates trusted devices and pending challenges as well. **Export page** saves up to 25 events as JSON. Protect downloaded files.

The demo migrates its development database on startup. The social test server uses a separate test database. Use **Edit profile** for name, image and confirmed account deletion. Verified users can manage connections under **Link a sign-in provider**. Unlinking signs out all devices. The demo explicitly enables self-deletion and uses the development inbox.

### User administration

At [the platform dashboard](http://admin.localhost:3210), open a workspace and choose **Users**. Search or filter the directory and choose **Manage user** to edit a profile, reset a password, set a timed suspension, revoke an individual session, delete the account or impersonate it. During impersonation, use **Open reports** and **Open billing** to check the user's actual permissions. **Stop impersonation** ends delegated access. The ordinary workspace tab keeps its own login.

## Phone authentication

Choose **Continue with phone** to register or sign in with a code, or use a password and phone recovery. **Change phone number** links a number to the signed-in account and signs out existing sessions. The demo writes PhoneOtp and PhoneReset messages to the private local test inbox. No SMS is sent. Run `pnpm test tests/phone.spec.ts` from web to exercise registration, recovery and sign-in. The default local SQL port is 15439. Set `DemoSqlPort` to test with a disposable server on a different loopback port.

## Guest feedback

The demo API registers Guest Access and creates its own feedback table. The Next.js proxy checks the browser origin and forwards start, end and feedback requests. With both servers running, run `pnpm test tests/guest.spec.ts` from web. The browser test loads the public rating choices twice, checks that workspace reports stay private, corrects an invalid rating, submits twice and verifies denial after ending the guest session. See [Feedback.cs](api/Feedback.cs) for validation and an application-owned SQL write.

## Google reCAPTCHA v3

The demo defaults to disabled. Register the browser hostname with Google and set the server-only environment variable `Recaptcha__SecretKey` before starting the API. Set `NEXT_PUBLIC_RECAPTCHA_SITE_KEY` to the matching public site key before building the web app. Restart both processes after changes. Never put the secret in Next.js variables. Configure both sides together. A site key alone cannot enforce verification.

The browser requests a fresh proof on email or username login, registration and password reset requests. The proxy forwards only the challenge header for these routes. The API checks the action, a minimum score of 0.5 and the local browser hostname. Use localhost for Studio. For other workspaces use the corresponding slug.localhost hostname. The admin host is excluded.

## Usernames

The demo enables AddUsername for tenant accounts. Startup applies Usernames and TransientSessionCookies to the local demo database. Register with an optional username or use Edit profile to assign one. The registration form checks availability on blur. Sign in with email or username in the same field. Users can edit the display username independently. Platform login remains email-only. When reCAPTCHA v3 is enabled the username action is sign_in_username.

Run `pnpm test username.spec.ts` in web against the running servers to check registration, rename, rejection of the old identifier and case-insensitive sign-in.

## Optional session bearer tests

Set `Bearer__SigningKey` in the API process environment to a Base64-encoded random key of at least 32 bytes before running `sh api.sh`. The demo enables signed-only session credentials when this variable is present. Leave it unset for ordinary cookie-only sessions. Enabling or disabling signed cookies can require signing in again.

Run `BEARER_TESTS=1 pnpm test bearer.spec.ts` from web with the API and Next.js running and reCAPTCHA disabled for the local fixture. The test calls the pinned HTTPS API directly without cookies, then checks that browser sign-in still works and the Next.js proxy omits the session token header. Never expose the signing key through a public web environment variable.

## Sliding sessions and report access

The API applies `SlidingSessions` at startup. Studio enables automatic renewal after one day for seven-day sessions with a 30-day absolute limit. Under **Settings → Sessions and MFA**, enable custom lifetimes to override sliding expiration and the renewal interval. Clear custom lifetimes to inherit the host configuration.

On navigation the browser reads `/api/auth/get-session` once so it receives any renewed HttpOnly cookies. Server component reads suppress renewal because they cannot deliver those cookies. Authenticated requests can extend the session, including background requests. There is no heartbeat or inactivity timeout.

**Preview report** calls a cookie-protected backend that uses a separate application JWT to read the report. The API keeps a rotating pair per tenant and session in process, shared by all tabs. It refreshes on demand within two seconds of access-token expiry or after expiration and retries an unauthorized GET once. A rejected refresh requires signing in again. The ephemeral application key and process-local cache are for this single-server demo. Production replicas require stable managed keys and shared coordination. The ES256 assertion and JWKS routes are separate.

For a short local test, start the API with `DemoRenewalSeconds=3 DemoAccessSeconds=8 sh api.sh`. With the web server running, run `SHORT_RENEWAL=1 pnpm test tests/renewal.spec.ts` from web. The test waits for the access token to expire and checks two simultaneous reads, cookie extension and logout.
