import { expect, test } from "@playwright/test";

test("public feedback allows repeated lookups and saves until sign-out", async ({ page }) => {
  await page.goto("/");
  const statuses = await page.evaluate(async () => {
    const get = async (path: string) => (await fetch(path)).status;
    const post = async (path: string, value?: number) => (await fetch(path, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ value }),
    })).status;
    const ratings = "/api/feedback/ratings";
    return [
      await get(ratings), await post("/api/auth/guest/start"),
      await get(ratings), await get(ratings), await get("/api/workspace/reports"),
      await post("/api/feedback", 9), await post("/api/feedback", 5),
      await post("/api/feedback", 4), await get(ratings),
      await post("/api/auth/guest/end"), await post("/api/feedback", 5), await get(ratings),
    ];
  });
  expect(statuses).toEqual([401, 204, 200, 200, 401, 400, 204, 204, 200, 204, 401, 401]);
});
