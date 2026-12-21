// Relay cross-site form_post to the same-origin callback. Only the subsequent
// JSON request with the original browser's verifier can redeem this state.
export async function POST(request: Request) {
  if (request.headers.get("host") !== "localhost:3210" ||
      request.headers.get("content-type")?.split(";")[0] !== "application/x-www-form-urlencoded" ||
      Number(request.headers.get("content-length") ?? Infinity) > 16384)
    return new Response(null, { status: 400 });
  const form = new URLSearchParams(await request.text());
  const fields = new URLSearchParams();
  for (const key of ["state", "code", "iss", "error"]) {
    if (form.getAll(key).length > 1) return new Response(null, { status: 400 });
    if (form.has(key)) fields.set(key, form.get(key)!);
  }
  return new Response(null, { status: 303, headers: {
    location: "/auth/callback#" + fields.toString(), "cache-control": "no-store", "referrer-policy": "no-referrer",
  } });
}
