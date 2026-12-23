import { readFileSync } from "node:fs";
import { request } from "node:https";

import { headers } from "next/headers";

export function localTenant(host: string | null) {
  if (host === "localhost:3210" || host === "127.0.0.1:3210") return "studio";
  const slug = /^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)\.localhost:3210$/.exec(host ?? "")?.[1];
  return slug === "www" ? undefined : slug;
}
const certificate = readFileSync("../demo.crt");

export async function backend(path: string, cookie: string, body?: string, userAgent = "", captcha?: string | null, render = false): Promise<Response> {
  const slug = localTenant((await headers()).get("host"));
  if (!slug || (slug === "admin") !== path.startsWith("/api/platform/"))
    return new Response(null, { status: 404 });
  const host = slug + ".example.test";
  // The route checks the browser origin before forwarding these writes.
  const guestWrite = body !== undefined && (path.startsWith("/api/auth/guest/") || path === "/api/feedback");
  return new Promise((resolve, reject) => {
    const req = request({
      hostname: "127.0.0.1",
      servername: "studio.example.test", // Fixed, pinned loopback API certificate.
      ca: certificate,
      port: 7249,
      path,
      method: body === undefined ? "GET" : "POST",
      headers: {
        host, cookie, "user-agent": userAgent, "content-type": "application/json",
        ...(render ? { "x-studio-render": "1" } : {}),
        ...(captcha ? { "x-captcha-response": captcha } : {}),
        ...(guestWrite ? { origin: "https://" + host, "x-guest-access": "1" } : {}),
      },
      timeout: captcha ? 13000 : 8000,
    }, (res) => {
      const headers = new Headers({ "cache-control": "no-store" });
      if (res.headers["content-type"]) headers.set("content-type", res.headers["content-type"]);
      if (res.headers["retry-after"]) headers.set("retry-after", res.headers["retry-after"]);
      for (const value of res.headers["set-cookie"] ?? []) headers.append("set-cookie", value);
      const chunks: Buffer[] = [];
      res.on("data", chunk => chunks.push(chunk));
      res.on("error", reject);
      res.on("end", () => resolve(new Response(res.statusCode === 204 ? null : Buffer.concat(chunks), { status: res.statusCode, headers })));
    });
    req.on("timeout", () => req.destroy(new Error("API timeout")));
    req.on("error", reject);
    req.end(body);
  });
}
