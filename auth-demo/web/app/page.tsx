import { cookies, headers } from "next/headers";
import { backend, localTenant } from "../lib/backend";
import Account from "./account";
import Administration from "./administration/administration";

export default async function Home() {
  const cookie = (await cookies()).toString();
  const slug = localTenant((await headers()).get("host"));
  if (slug === "admin") {
    const list = await backend("/api/platform/tenants", cookie);
    if (!list.ok && list.status !== 401) throw new Error("Could not load tenants");
    return <Administration initial={list.ok ? await list.json() : null} />;
  }

  const render = (path: string) => backend(path, cookie, undefined, "", null, true);
  const policy = await render("/api/auth/options");
  if (!policy.ok) return <section><h1>Workspace unavailable</h1><p>Check the workspace address or contact your administrator.</p></section>;
  const options = await policy.json();
  const response = await render("/api/me");
  if (response.status === 401) return <Account user={null} options={options} />;
  if (!response.ok) throw new Error("Could not load account");

  const access = await render("/api/workspace/access");
  if (access.status === 401) return <Account user={null} options={options} />;
  if (!access.ok) throw new Error("Could not load workspace permissions");
  return <Account options={options} user={{ ...await response.json(), access: await access.json() }} />;
}
