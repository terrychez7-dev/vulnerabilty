// v2: KEV와 KISA를 CVE 기준으로 합칩니다. 화면 행은 두 종류입니다.
// - KEV 행(CVE 단위): KEV 항목에 같은 CVE를 다룬 KISA 공지를 붙입니다.
// - KISA 행(공지 단위): KEV에 없는 CVE가 하나라도 있거나 CVE가 없는 공지. 한 공지에 CVE가 수십 개인
//   경우(Oracle·Microsoft 정기 공지)가 많아, CVE마다 행을 만들지 않고 공지 하나를 한 행으로 둡니다.
import type { Vuln } from "@/components/Dashboard";
import { isCisaRelay } from "./kisa";

export type NoticeLite = {
  notice_id: string;
  idx: number | null;
  title: string;
  url: string;
  published_at: string;
  vendor: string | null;
  products: string[];
  area: string;
  cves: string[];
};

/** 공지별 집계 (kisa_notice_stats_v). max_cvss·top_attack_vector·critical_count는 KEV에 없는 CVE 기준입니다. */
export type NoticeStats = {
  notice_id: string;
  cve_count: number;
  kev_count: number;
  max_cvss: number | null;
  top_attack_vector: string | null;
  critical_count: number;
};

/** 공지 상세 API(/api/v2/notice)가 돌려주는 CVE 한 건 */
export type NoticeCve = {
  cve_id: string;
  in_kev: boolean;
  status: string | null;
  cvss_score: number | null;
  cvss_severity: string | null;
  attack_vector: string | null;
  title: string | null;
};

/** 1 최우선: KEV 등재 + KISA 자체 공지 / 2 높음: KEV만 / 3 보통: KISA만 */
export type Priority = 1 | 2 | 3;
export const PRIORITY_NAME: Record<Priority, string> = { 1: "최우선", 2: "높음", 3: "보통" };

export type Item = {
  key: string;
  kind: "kev" | "kisa";
  priority: Priority;
  date: string; // YYYY-MM-DD: KEV 등재일 또는 공지일
  area: string;
  vendor: string;
  product: string;
  title: string;
  cvss: number | null;
  attackVector: string | null;
  kev: Vuln | null;
  notices: NoticeLite[]; // KEV 행: 이 CVE를 다룬 공지 / KISA 행: 그 공지 하나
  cveCount: number; // KISA 행: 공지의 CVE 수
  kevCount: number; // KISA 행: 그중 KEV에 있는 수
  critical: number; // KISA 행: KEV에 없는 CVE 중 CVSS 9.0 이상 수
};

const day = (iso: string) => iso.slice(0, 10);

export function mergeItems(input: {
  kev: Vuln[]; // 기간 안 KEV 항목
  kevOther: Vuln[]; // 기간 밖이지만 기간 안 KISA 공지에 나온 KEV 항목
  notices: NoticeLite[]; // 기간 안 공지 + 기간 안 KEV CVE를 다룬 공지
  sinceIso: string;
  stats: Map<string, NoticeStats>;
}): Item[] {
  const kevMap = new Map<string, Vuln>();
  for (const v of [...input.kevOther, ...input.kev]) kevMap.set(v.cve_id, v);
  const byCve = new Map<string, NoticeLite[]>();
  for (const n of input.notices) for (const c of n.cves) byCve.set(c, [...(byCve.get(c) ?? []), n]);
  const since = day(input.sinceIso);
  const items: Item[] = [];

  // KEV 행: 기간 안 KEV 항목 + 기간 안 KISA 자체 공지에 나온 기간 밖 KEV 항목
  const kevRows = new Map<string, Vuln>(input.kev.map((v) => [v.cve_id, v]));
  for (const v of input.kevOther) {
    if ((byCve.get(v.cve_id) ?? []).some((n) => !isCisaRelay(n.title) && day(n.published_at) >= since)) kevRows.set(v.cve_id, v);
  }
  for (const v of kevRows.values()) {
    const notices = (byCve.get(v.cve_id) ?? []).sort((a, b) => b.published_at.localeCompare(a.published_at));
    const own = notices.filter((n) => !isCisaRelay(n.title));
    const latestOwn = own[0] ? day(own[0].published_at) : "";
    items.push({
      key: v.cve_id,
      kind: "kev",
      priority: own.length ? 1 : 2,
      date: v.date_added >= since ? v.date_added : latestOwn || v.date_added,
      area: v.area,
      vendor: v.vendor,
      product: v.product,
      title: v.title_ko ?? v.vuln_name ?? v.cve_id,
      cvss: v.cvss_score,
      attackVector: v.attack_vector,
      kev: v,
      notices,
      cveCount: 0,
      kevCount: 0,
      critical: 0,
    });
  }

  // KISA 행: 기간 안 자체 공지 중 KEV에 없는 CVE가 있거나 CVE가 없는 공지
  for (const n of input.notices) {
    if (isCisaRelay(n.title) || day(n.published_at) < since) continue;
    const st = input.stats.get(n.notice_id);
    const cveCount = st?.cve_count ?? n.cves.length;
    const kevCount = st?.kev_count ?? n.cves.filter((c) => kevMap.has(c)).length;
    if (cveCount && kevCount === cveCount) continue; // KEV 행에 이미 붙어 있습니다.
    items.push({
      key: `KISA:${n.notice_id}`,
      kind: "kisa",
      priority: 3,
      date: day(n.published_at),
      area: n.area,
      vendor: n.vendor ?? "",
      product: n.products.slice(0, 3).join(", "),
      title: n.title,
      cvss: st?.max_cvss ?? null,
      attackVector: st?.top_attack_vector ?? null,
      kev: null,
      notices: [n],
      cveCount,
      kevCount,
      critical: st?.critical_count ?? 0,
    });
  }

  // 우선순위 → 최신 날짜 → CVSS 순
  return items.sort((a, b) => a.priority - b.priority || b.date.localeCompare(a.date) || (b.cvss ?? 0) - (a.cvss ?? 0));
}
