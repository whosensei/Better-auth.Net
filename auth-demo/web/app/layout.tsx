import "@fontsource-variable/dm-sans";
import "./style.css";
import { headers } from "next/headers";
import { localTenant } from "../lib/backend";
import { Layers3 } from "lucide-react";

export const metadata = { title: "Studio | Account" };

export default async function Layout({ children }: { children: React.ReactNode }) {
  const slug = localTenant((await headers()).get("host"));
  const title = slug === "admin" ? "Platform administration" : slug === "studio" ? "Studio" : slug;
  return <html lang="en"><body>
    <header><Layers3 size={28} strokeWidth={2.4} />{title}</header>
    <main>{children}</main>
  </body></html>;
}
