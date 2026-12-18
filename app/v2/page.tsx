import type { SupabaseClient } from "@supabase/supabase-js";
import { readClient } from "@/lib/supabase";
import { AREAS } from "@/lib/areas";
import type { Vuln } from "@/components/Dashboard";
import { mergeItems, type NoticeLite, type NoticeStats } from "@/lib/v2/merge";
import DashboardV2, { type V2Sync } from "@/components/v2/DashboardV2";
import "./v2.css";

export const dynamic = "force-dynamic";
export const metadata = { title: "인프라 취약점 현황 v2 (KEV + KISA)" };

const PERIODS = [30, 90, 180, 365];
const SOURCES = ["all", "both", "kev", "kisa"];
const KEV_COLS =
  "cve_id,vendor,product,vuln_name,date_added,due_date,short_description,required_action,ransomware,forensic_triage,notes,cwes,area,cve_published,cve_title,cvss_score,cvss_severity,cvss_vector,attack_vector,affected,fixed,title_ko,summary_ko,scenario_ko,action_ko";
const STATS_COLS = "notice_id,cve_count,kev_count,max_cvss,top_attack_vector,critical_count";
const NOTICE_COLS = "notice_id,idx,title,url,published_at,vendor,products,area,cves"; // 본문은 /api/v2/notice에서 필요할 때 받습니다.

type SP = Promise<Record<string, string | string[] | undefined>>;
const one = (v: string | string[] | undefined) => (Array.isArray(v) ? v[0] : v);

/** in() 조건을 나눠 동시에 조회합니다 (주소 길이 제한). */
async function inChunks<T>(
  db: SupabaseClient, table: string, cols: string, key: string, ids: string[], size = 150,
  extra?: (q: any) => any,
): Promise<T[]> {
  const parts: string[][] = [];
  for (let i = 0; i < ids.length; i += size) parts.push(ids.slice(i, i + size));
  const res = await Promise.all(
    parts.map(async (part) => {
      let q = db.from(table).select(cols).in(key, part).limit(5000);
      if (extra) q = extra(q);
      const { data, error } = await q;
      if (error) throw new Error(`${table} 조회 실패: ${error.message}`);
      return (data ?? []) as T[];
    }),
  );
  return res.flat();
}

async function load(days: number) {
  const sinceIso = new Date(Date.now() - days * 86_400_000).toISOString();
  const since = sinceIso.slice(0, 10);
  const db = readClient();
  const [kevRes, noticeRes, kevRun, kisaRun] = await Promise.all([
    db.from("kev_dashboard_v").select(KEV_COLS).gte("date_added", since).order("date_added", { ascending: false }).limit(2000),
    db.from("kisa_notices").select(NOTICE_COLS).gte("published_at", sinceIso).order("published_at", { ascending: false }).limit(2000),
    db.from("sync_runs").select("finished_at,catalog_version,status").in("status", ["ok", "partial"]).order("started_at", { ascending: false }).limit(1),
    db.from("kisa_sync_runs").select("finished_at,source,status").in("status", ["ok", "partial"]).order("started_at", { ascending: false }).limit(1),
  ]);
  if (kevRes.error) throw new Error(kevRes.error.message);
  if (noticeRes.error) throw new Error(noticeRes.error.message);
  const kev = (kevRes.data ?? []) as unknown as Vuln[];
  const notices = (noticeRes.data ?? []) as unknown as NoticeLite[];
  const kevIds = new Set(kev.map((v) => v.cve_id));
  const noticeIds = new Set(notices.map((n) => n.notice_id));

  const [links, kevLinks, statsA] = await Promise.all([
    // 기간 안 KEV 항목을 다룬 공지(기간 밖 공지 포함)
    inChunks<{ notice_id: string }>(db, "kisa_notice_cves", "notice_id", "cve_id", [...kevIds]),
    // 기간 안 공지에 나온 KEV CVE (기간 밖 KEV 항목을 찾기 위해)
    inChunks<{ cve_id: string }>(db, "kisa_notice_cve_v", "cve_id", "notice_id", [...noticeIds], 150, (q) => q.eq("in_kev", true)),
    inChunks<NoticeStats>(db, "kisa_notice_stats_v", STATS_COLS, "notice_id", [...noticeIds]),
  ]);
  const extraIds = [...new Set(links.map((l) => l.notice_id))].filter((id) => !noticeIds.has(id));
  const otherCves = [...new Set(kevLinks.map((l) => l.cve_id))].filter((c) => !kevIds.has(c));
  const [extra, kevOther, statsB] = await Promise.all([
    inChunks<NoticeLite>(db, "kisa_notices", NOTICE_COLS, "notice_id", extraIds),
    inChunks<Vuln>(db, "kev_dashboard_v", KEV_COLS, "cve_id", otherCves, 100),
    inChunks<NoticeStats>(db, "kisa_notice_stats_v", STATS_COLS, "notice_id", extraIds),
  ]);

  const items = mergeItems({
    kev,
    kevOther,
    notices: [...notices, ...extra],
    sinceIso,
    stats: new Map([...statsA, ...statsB].map((x) => [x.notice_id, x])),
  });
  const sync: V2Sync = {
    kev: (kevRun.data?.[0] as V2Sync["kev"]) ?? null,
    kisa: (kisaRun.data?.[0] as V2Sync["kisa"]) ?? null,
  };
  return { items, since, sync };
}

export default async function Page({ searchParams }: { searchParams: SP }) {
  const sp = await searchParams;
  const days = PERIODS.includes(Number(one(sp.days))) ? Number(one(sp.days)) : 30;
  const areaParam = one(sp.area) ?? "all";
  const area = areaParam === "all" || AREAS.some((a) => a.key === areaParam) ? areaParam : "all";
  const src = SOURCES.includes(one(sp.src) ?? "") ? one(sp.src)! : "all";
  const sel = one(sp.item) ?? null;

  let data: Awaited<ReturnType<typeof load>>;
  try {
    data = await load(days);
  } catch (e) {
    console.error("[v2] load failed", e);
    return (
      <main className="wrap">
        <h1>데이터를 불러오지 못했습니다</h1>
        <p className="mut">
          Supabase 연결 설정과 v2 스키마(supabase/migrations/002_v2_kisa.sql) 적용 여부를 확인하세요.
        </p>
      </main>
    );
  }

  return (
    <DashboardV2
      items={data.items}
      days={days}
      since={data.since}
      initialArea={area}
      initialSrc={src}
      initialItem={sel}
      periods={PERIODS}
      areas={AREAS.map(({ key, name }) => ({ key, name }))}
      sync={data.sync}
    />
  );
}
