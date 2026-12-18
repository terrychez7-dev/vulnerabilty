import { readClient } from "@/lib/supabase";

// v2 화면용: KISA 공지 하나의 본문과 CVE 상세를 돌려줍니다. 공개 정보라 인증 없이 읽기 키로 조회합니다.
export const dynamic = "force-dynamic";

export async function GET(req: Request) {
  const id = new URL(req.url).searchParams.get("id") ?? "";
  if (!/^[0-9a-f]{24}$/i.test(id)) return Response.json({ error: "잘못된 공지 ID" }, { status: 400 });
  const db = readClient();
  const [notice, cves] = await Promise.all([
    db.from("kisa_notices").select("notice_id,content").eq("notice_id", id).maybeSingle(),
    db
      .from("kisa_notice_cve_v")
      .select("cve_id,in_kev,status,cvss_score,cvss_severity,attack_vector,title")
      .eq("notice_id", id)
      .order("in_kev", { ascending: false })
      .order("cvss_score", { ascending: false, nullsFirst: false })
      .limit(2000),
  ]);
  if (notice.error || cves.error) return Response.json({ error: "조회 실패" }, { status: 500 });
  if (!notice.data) return Response.json({ error: "공지 없음" }, { status: 404 });
  return Response.json(
    { content: notice.data.content, cves: cves.data ?? [] },
    { headers: { "cache-control": "public, s-maxage=600, stale-while-revalidate=3600" } },
  );
}
