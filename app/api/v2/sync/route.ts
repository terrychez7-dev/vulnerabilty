import { timingSafeEqual } from "node:crypto";
import { revalidatePath } from "next/cache";
import { runKisaSync } from "@/lib/v2/sync";

// v2 동기화: KISA 공지 수집. v1의 /api/sync와 따로 호출하고, 같은 CRON_SECRET으로 인증합니다.
export const dynamic = "force-dynamic";
export const maxDuration = 300;

function authorized(header: string | null, secret: string | undefined): boolean {
  if (!secret || !header) return false;
  const a = Buffer.from(header);
  const b = Buffer.from(`Bearer ${secret}`);
  return a.length === b.length && timingSafeEqual(a, b);
}

export async function GET(req: Request) {
  if (!authorized(req.headers.get("authorization"), process.env.CRON_SECRET)) {
    return new Response("Unauthorized", { status: 401 });
  }
  try {
    const result = await runKisaSync({
      trigger: req.headers.get("user-agent")?.includes("vercel-cron") ? "cron" : "manual",
      budgetMs: (maxDuration - 30) * 1000,
      log: (m) => console.log(`[v2-sync] ${m}`),
    });
    revalidatePath("/v2");
    return Response.json(result);
  } catch (e) {
    console.error("[v2-sync] failed", e);
    return Response.json({ error: (e as Error).message }, { status: 500 });
  }
}
