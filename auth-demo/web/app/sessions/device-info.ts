export type DeviceSession = {
  id: string;
  userAgent: string | null;
  isCurrent: boolean;
  lastSeenAt: string | null;
  expiresAt: string;
};

export function describeDevice(userAgent: string | null) {
  const agent = userAgent ?? "";
  const browser = [
    ["Edg/", "Edge"], ["Firefox/", "Firefox"], ["CriOS/", "Chrome"],
    ["Chrome/", "Chrome"], ["Safari/", "Safari"],
  ].find(([part]) => agent.includes(part))?.[1] ?? "Browser";
  const platform = ["Android", "iPhone", "iPad", "Windows", "Macintosh", "Linux"]
    .find(part => agent.includes(part));
  return {
    label: platform ? browser + " on " + (platform === "Macintosh" ? "Mac" : platform) : browser,
    mobile: /Android|iPhone|iPad/.test(agent),
  };
}

export function localTime(value: string) {
  return new Date(value).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}
