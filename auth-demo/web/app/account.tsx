"use client";

import { credentialHeaders } from "../lib/recaptcha";
import { securityMessage } from "../lib/security-message";
import AcceptInvitation from "./invitations/accept-invitation";
import PhoneForm from "./credentials/phone-form";
import Profile from "./profile";
import SocialButtons from "./social/social-buttons";
import TwoFactor, { type Challenge } from "./two-factor/two-factor";
import Accounts from "./sessions/accounts";
import Devices from "./sessions/devices";
import CredentialForm, { type AccountAction } from "./credentials/credential-form";
import WorkspaceAccess, { type Access } from "./workspace-access";
import { useEffect, useState, type FormEvent } from "react";
import { ArrowRight, Eye, EyeOff, LogOut, ShieldCheck } from "lucide-react";

type User = { username?: string; displayUsername?: string; phoneNumber?: string; image?: string; externalType?: string; hasPassword: boolean; name: string; email: string; emailVerified: boolean; twoFactorEnabled: boolean; tenantId: string; access: Access };

type Options = { slug: string; allowPassword: boolean; allowRegistration: boolean; allowInvitations: boolean };

export default function Account({ user: signedIn, options }: { user: User | null; options: Options }) {
  useEffect(() => {
    if (!signedIn) return;
    // A single navigation read lets the browser receive any renewed HttpOnly cookie.
    void fetch("/api/auth/get-session", { cache: "no-store" }).catch(() => {});
  }, [signedIn]);

  const [accounts, setAccounts] = useState(false);
  const [adding, setAdding] = useState(false);
  const user = adding ? null : signedIn;
  const workspace = options.slug === "studio" ? "Studio" : options.slug;
  const [phone, setPhone] = useState(false);
  const [removePhone, setRemovePhone] = useState(false);
  const [invited, setInvited] = useState(false);
  const [verificationEmail, setVerificationEmail] = useState("");
  const [profile, setProfile] = useState(false);
  const [linking, setLinking] = useState(false);
  const [factor, setFactor] = useState<Challenge | "settings" | null>(null);
  const [showDevices, setShowDevices] = useState(false);
  const [action, setAction] = useState<AccountAction | null>(null);
  const [availability, setAvailability] = useState("");
  const [register, setRegister] = useState(false);
  const [visible, setVisible] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function checkUsername(input: HTMLInputElement) {
    const username = input.value;
    if (!username || !input.validity.valid) return;
    try {
      const response = await fetch("/api/auth/is-username-available", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username }),
      });
      if (!response.ok) return;
      const { available } = await response.json();
      if (input.isConnected && input.value === username)
        setAvailability(available ? "Username available." : "This username is taken.");
    } catch {
      // Registration performs the authoritative uniqueness check.
    }
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError("");
    const values = new FormData(event.currentTarget);
    const identifier = String(values.get("email") ?? "").trim();
    const byUsername = !user && !register && !identifier.includes("@");
    if (register && !values.get("username")) values.delete("username");
    if (byUsername) {
      values.set("username", identifier);
      values.delete("email");
    }
    const action = user ? "sign-out" : register ? "sign-up/email" : byUsername ? "sign-in/username" : "sign-in/email";
    try {
      const response = await fetch("/api/auth/" + action, {
        method: "POST",
        headers: await credentialHeaders(action),
        body: JSON.stringify(Object.fromEntries(values)),
      });
      if (response.ok) {
        if (!user) {
          const body = await response.json();
          if (body.verificationRequired) {
            setBusy(false);
            setAction("confirm");
            return;
          }
          if (body.twoFactorRequired) {
            setBusy(false);
            setFactor(body);
            return;
          }
        }
        location.reload();
        return;
      }
      if (!user && response.status === 403 && (await response.clone().json().catch(() => null))?.code === "EMAIL_NOT_VERIFIED") {
        setVerificationEmail(byUsername ? "" : identifier);
        setAction("verify");
        setBusy(false);
        return;
      }
      setError(await securityMessage(response) ?? (response.status === 409 ? "This email is registered. Try signing in."
        : response.status === 401 ? (byUsername ? "Check your username and password." : "Check your email and password.")
        : "Could not complete your request. Please try again."));
    } catch {
      setError("Connection failed. Please try again.");
    }
    setBusy(false);
  }

  if (accounts) return <Accounts onBack={() => setAccounts(false)}
    onAdd={() => { setAccounts(false); setAdding(true); }} />;

  if (factor) return <TwoFactor initial={factor} enabled={!!user?.twoFactorEnabled}
    hasPassword={options.allowPassword && user?.hasPassword} emailVerified={!!user?.emailVerified} cancel={() => setFactor(null)} />;

  if (phone || removePhone) return <PhoneForm link={!!user} remove={removePhone} password={options.allowPassword && (!user || user.hasPassword)}
    challenge={setFactor} cancel={() => { setPhone(false); setRemovePhone(false); }} />;

  if (invited) return <AcceptInvitation workspace={workspace} allowPassword={options.allowPassword}
    challenge={setFactor} cancel={() => setInvited(false)} />;

  if (user && profile) return <Profile user={user} password={user.hasPassword && options.allowPassword}
    cancel={() => setProfile(false)} />;
  if (linking) return <SocialButtons link passwordRequired={user?.hasPassword && options.allowPassword} cancel={() => setLinking(false)} />;

  if (user && showDevices) return <Devices onBack={() => setShowDevices(false)} />;
  if (action) return <CredentialForm action={action} email={user?.email ?? verificationEmail} cancel={() => setAction(null)} />;

  const temporaryEmail = user?.phoneNumber && user.email.endsWith("@phone.invalid");
  if (user) return <form onSubmit={submit}>
    {user.image ? <img src={user.image} width="48" height="48" alt="" referrerPolicy="no-referrer" className="avatar" />
      : <ShieldCheck size={36} color="#166848" />}
    <h1>Welcome, {user.name}</h1>
    <p>You’re signed in to {workspace}.</p>
    {user.externalType && <p>External user · {user.externalType}</p>}
    <dl>
      {user.phoneNumber && <><dt>Verified phone</dt><dd>{user.phoneNumber}</dd></>}
      {user.username && <><dt>Username</dt><dd>{user.username}</dd></>}
      {user.displayUsername && user.displayUsername !== user.username && <><dt>Display username</dt><dd>{user.displayUsername}</dd></>}
      {!temporaryEmail && <><dt>Email address</dt><dd>{user.email}</dd></>}
      <dt>Tenant ID</dt><dd>{user.tenantId}</dd></dl>
    <div className="security">
      <button type="button" onClick={() => setPhone(true)}>Change phone number</button>
      <button type="button" onClick={() => setProfile(true)}>Edit profile</button>
      {user.emailVerified && user.phoneNumber &&
        <button type="button" onClick={() => setRemovePhone(true)}>Remove phone number</button>}
      {temporaryEmail ? <span>{user.hasPassword ? "Use Change email to add an email address."
        : "To add an email, sign out and set a password using phone recovery."}</span>
        : user.emailVerified ? <span>Email verified</span> :
        <button type="button" onClick={() => setAction("verify")}>Verify email</button>}
      {user.hasPassword && options.allowPassword && <>
        <button type="button" onClick={() => setAction("email")}>Change email</button>
        <button type="button" onClick={() => setAction("password")}>Change password</button>
      </>}
      <button type="button" onClick={() => setFactor("settings")}>Two-step verification</button>
      <button type="button" onClick={() => setAccounts(true)}>Switch accounts</button>
      <button type="button" onClick={() => setShowDevices(true)}>Manage devices</button>
    </div>
    {user.emailVerified && <SocialButtons onLink={() => setLinking(true)} />}
    <WorkspaceAccess access={user.access} allowPreview />
    <button className="primary" disabled={busy}>Sign out <LogOut size={18} /></button>
    <div role="alert">{error}</div>
  </form>;

  return <form onSubmit={submit}>
    {adding && <button type="button" onClick={() => location.reload()}>Back to account</button>}
    <h1>{register ? "Create an account" : "Welcome back"}</h1>
    <p>{register ? "Join the" : "Sign in to your"} {workspace} workspace.</p>
    {options.allowPassword && <>
    {register && <label>Full name<input name="name" required autoComplete="name" maxLength={200} placeholder="Alex Morgan" /></label>}
    <label>{register ? "Email address" : "Email address or username"}
      <input name="email" required type={register ? "email" : "text"} autoComplete={register ? "email" : "username"}
        autoCapitalize="none" maxLength={254} placeholder={register ? "you@example.com" : "Email or username"} />
    </label>
    {register && <label>Username (optional)<input name="username" autoComplete="username" autoCapitalize="none"
      minLength={3} maxLength={30} pattern="[a-zA-Z0-9_.]+" placeholder="alex.morgan"
      onChange={() => setAvailability("")} onBlur={event => void checkUsername(event.currentTarget)} /></label>}
    {register && availability && <small role="status">{availability}</small>}
    <div className="password-label">
      <label htmlFor="password">Password</label>
      {!register && <button type="button" onClick={() => setAction("recover")}>Forgot password?</button>}
    </div>
    <div className="password">
      <input id="password" name="password" type={visible ? "text" : "password"} required
        minLength={register ? 8 : 1} maxLength={128} autoComplete={register ? "new-password" : "current-password"}
        placeholder={register ? "At least 8 characters" : "Enter your password"} />
      <button type="button" aria-label={visible ? "Hide password" : "Show password"} onClick={() => setVisible(!visible)}>
        {visible ? <EyeOff size={19} /> : <Eye size={19} />}
      </button>
    </div>
    <div role="alert">{error}</div>
    <button disabled={busy} className="primary">{busy ? "Please wait…" : register ? "Create account" : "Sign in"} <ArrowRight size={18} /></button>
    </>}
    {!register && <footer><button type="button" onClick={() => setPhone(true)}>Continue with phone</button></footer>}
    {!register && <SocialButtons />}
    {options.allowPassword && options.allowRegistration && <footer>{register ? "Already have an account?" : "New to Studio?"} <button type="button" disabled={busy}
      onClick={() => { setAvailability(""); setRegister(!register); setError(""); setVisible(false); }}>
      {register ? "Sign in" : "Create account"}</button></footer>}
    {!adding && <footer><button type="button" onClick={() => setAccounts(true)}>Switch accounts</button></footer>}
    {!register && options.allowInvitations && <footer>
      <button type="button" onClick={() => setInvited(true)}>Accept invitation</button>
    </footer>}
  </form>;
}
