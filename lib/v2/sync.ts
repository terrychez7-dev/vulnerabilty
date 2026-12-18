// v2 동기화: KISA 공지 저장 → KEV에 없는 CVE 보강. v1 동기화(lib/sync.ts)와 따로 실행합니다.
// KEV 데이터는 v1 동기화가 채운 kev_vulns를 읽기만 합니다.
// KISA 공지는 원래 한국어라 Claude 요약을 만들지 않습니다.
import type { SupabaseClient } from "@supabase/supabase-js";
import { adminClient } from "../supabase";
import { enrichCve, type Enrichment } from "../cve";
import { fetchKisaNotices, type KisaNotice } from "./kisa";

export type KisaSyncOptions = {
  trigger: string;
  budgetMs: number;
  sinceDays?: number; // 이 기간 안의 공지만 받습니다. 기본 KISA_DAYS(30)
  maxPages?: number; // 목록 API 페이지 수 상한(10건/페이지, 페이지당 약 30초)
  preferRss?: boolean; // 매일 수집: RSS 먼저, 빈 구간만 목록 API (기본 true)
  enrichLimit?: number;
  log?: (msg: string) => void;
};

export type KisaSyncResult = {
  runId: number | null;
  source: "api" | "rss" | "rss+api";
  gap: boolean;
  fetched: number;
  noticesNew: number;
  noticesChanged: number;
  enriched: number;
  enrichErrors: number;
  pendingEnrich: number;
  durationMs: number;
  status: "ok" | "partial";
};

const DAY = 86_400_000;
const numEnv = (name: string, def: number) => {
  const n = Number(process.env[name]);
  return Number.isFinite(n) && n > 0 ? n : def;
};

async function pool<T>(items: T[], size: number, keepGoing: () => boolean, fn: (item: T) => Promise<void>) {
  let i = 0;
  const worker = async () => {
    while (i < items.length && keepGoing()) await fn(items[i++]);
  };
  await Promise.all(Array.from({ length: Math.min(size, items.length) }, worker));
}

/** PostgREST 1,000행 제한을 넘는 조회를 페이지 단위로 모두 읽습니다. */
async function readAll<T>(db: SupabaseClient, table: string, columns: string, orderBy: string, filter?: (q: any) => any): Promise<T[]> {
  const out: T[] = [];
  for (let from = 0; ; from += 1000) {
    let q = db.from(table).select(columns).order(orderBy).range(from, from + 999);
    if (filter) q = filter(q);
    const { data, error } = await q;
    if (error) throw new Error(`${table} 조회 실패: ${error.message}`);
    out.push(...((data ?? []) as T[]));
    if (!data || data.length < 1000) return out;
  }
}

/** Supabase 앞단 WAF가 공격 코드가 든 원문을 막을 수 있어, 묶음 실패 시 한 건씩, 그래도 막히면 fallback으로 저장합니다. */
async function saveWithRetry<T>(
  rows: T[],
  save: (r: T | T[]) => PromiseLike<{ error: { message: string } | null }>,
  fallback: (r: T) => T,
  label: (r: T) => string,
  log: (m: string) => void,
) {
  for (let i = 0; i < rows.length; i += 200) {
    const chunk = rows.slice(i, i + 200);
    if (!(await save(chunk)).error) continue;
    for (const r of chunk) {
      if (!(await save(r)).error) continue;
      const { error } = await save(fallback(r));
      if (error) throw new Error(`저장 실패 (${label(r)}): ${error.message.slice(0, 200)}`);
      log(`WAF 차단으로 원문 없이 저장 ${label(r)}`);
    }
  }
}

export async function runKisaSync(opts: KisaSyncOptions): Promise<KisaSyncResult> {
  const t0 = Date.now();
  const log = opts.log ?? (() => {});
  const left = () => opts.budgetMs - (Date.now() - t0);
  const db = adminClient();

  const { data: run } = await db.from("kisa_sync_runs").insert({ trigger: opts.trigger }).select("id").single();
  const runId = (run?.id as number | undefined) ?? null;

  try {
    // 1) KISA 공지 수집 → 신규·변경분만 저장
    const sinceDays = opts.sinceDays ?? numEnv("KISA_DAYS", 30);
    const sinceIso = new Date(Date.now() - sinceDays * DAY).toISOString();
    const { data: latestRow } = await db.from("kisa_notices").select("published_at").order("published_at", { ascending: false }).limit(1);
    const latestKnownIso = (latestRow?.[0]?.published_at as string | undefined) ?? null;
    const { notices, source, gap } = await fetchKisaNotices({
      sinceIso,
      maxPages: opts.maxPages ?? 6,
      latestKnownIso,
      preferRss: opts.preferRss ?? true,
      keepGoing: () => left() > opts.budgetMs * 0.4, // 남은 시간은 저장과 보강에 씁니다.
      log,
    });
    log(`KISA 공지 ${notices.length}건 (${source}, ${sinceIso.slice(0, 10)} 이후)`);

    const known = new Map<string, string>();
    const ids = notices.map((n) => n.notice_id);
    for (let i = 0; i < ids.length; i += 200) {
      const { data, error } = await db.from("kisa_notices").select("notice_id,content_hash").in("notice_id", ids.slice(i, i + 200));
      if (error) throw new Error(`kisa_notices 조회 실패: ${error.message}`);
      for (const r of data ?? []) known.set(r.notice_id as string, r.content_hash as string);
    }
    const changed = notices.filter((n) => known.get(n.notice_id) !== n.content_hash);
    const noticesNew = changed.filter((n) => !known.has(n.notice_id)).length;
    const now = new Date().toISOString();
    await saveWithRetry<KisaNotice & { updated_at: string }>(
      changed.map((n) => ({ ...n, updated_at: now })),
      (r) => db.from("kisa_notices").upsert(r, { onConflict: "notice_id" }),
      (r) => ({ ...r, content: null }),
      (r) => r.notice_id,
      log,
    );
    // 공지-CVE 연결은 바뀐 공지만 다시 만듭니다.
    const changedIds = changed.map((n) => n.notice_id);
    for (let i = 0; i < changedIds.length; i += 200) {
      const { error } = await db.from("kisa_notice_cves").delete().in("notice_id", changedIds.slice(i, i + 200));
      if (error) throw new Error(`kisa_notice_cves 정리 실패: ${error.message}`);
    }
    const links = changed.flatMap((n) => n.cves.map((cve_id) => ({ notice_id: n.notice_id, cve_id })));
    for (let i = 0; i < links.length; i += 500) {
      const { error } = await db.from("kisa_notice_cves").upsert(links.slice(i, i + 500), { onConflict: "notice_id,cve_id" });
      if (error) throw new Error(`kisa_notice_cves 저장 실패: ${error.message}`);
    }
    log(`KISA 신규 ${noticesNew}건, 변경 ${changed.length - noticesNew}건, CVE 연결 ${links.length}건`);

    // 2) KEV에 없는 KISA CVE 보강 (KISA_ENRICH_DAYS 이내 공지). KEV에 있는 CVE는 v1이 이미 보강합니다.
    const enrichSince = new Date(Date.now() - numEnv("KISA_ENRICH_DAYS", 180) * DAY).toISOString();
    const recentNotices = await readAll<{ notice_id: string; published_at: string; cves: string[] }>(
      db, "kisa_notices", "notice_id,published_at,cves", "notice_id", (q) => q.gte("published_at", enrichSince),
    );
    const kev = new Set((await readAll<{ cve_id: string }>(db, "kev_vulns", "cve_id", "cve_id")).map((r) => r.cve_id));
    const latest = new Map<string, string>(); // CVE → 가장 최근 공지 시각
    for (const n of recentNotices) for (const c of n.cves) if (!kev.has(c) && (latest.get(c) ?? "") < n.published_at) latest.set(c, n.published_at);
    const enrichAll = await readAll<{ cve_id: string; status: string; fetched_at: string }>(
      db, "kisa_cve_enrichment", "cve_id,status,fetched_at", "cve_id",
    );
    const enrichMap = new Map(enrichAll.map((e) => [e.cve_id, e]));
    const age = (ts: string) => Date.now() - Date.parse(ts);
    const recent30 = new Date(Date.now() - 30 * DAY).toISOString();
    const candidates = [...latest.entries()]
      .filter(([c, pub]) => {
        const e = enrichMap.get(c);
        if (!e) return true;
        if (e.status === "error") return age(e.fetched_at) > 6 * 3_600_000;
        if (e.status === "not_found") return age(e.fetched_at) > 3 * DAY;
        return pub >= recent30 && age(e.fetched_at) > 7 * DAY;
      })
      .sort((a, b) => b[1].localeCompare(a[1]));
    const pending = candidates.slice(0, opts.enrichLimit ?? 300).map(([c]) => c);

    const results: Enrichment[] = [];
    await pool(pending, 6, () => left() > 20_000, async (c) => {
      results.push(await enrichCve(c));
    });
    await saveWithRetry<Enrichment>(
      results,
      (r) => db.from("kisa_cve_enrichment").upsert(r, { onConflict: "cve_id" }),
      (r) => ({ ...r, description: null, error: "원문 설명 저장 차단(WAF): CVE 레코드 원문을 직접 확인하세요." }),
      (r) => r.cve_id,
      log,
    );
    const enrichErrors = results.filter((r) => r.status === "error").length;
    const pendingEnrich = Math.max(0, candidates.length - results.length); // 회당 상한에 걸려 남은 것도 셉니다.
    log(`KISA CVE 보강 ${results.length}건 (오류 ${enrichErrors}건, 대기 ${pendingEnrich}건)`);

    const result: KisaSyncResult = {
      runId,
      source,
      gap,
      fetched: notices.length,
      noticesNew,
      noticesChanged: changed.length - noticesNew,
      enriched: results.length,
      enrichErrors,
      pendingEnrich,
      durationMs: Date.now() - t0,
      status: pendingEnrich > 0 || gap ? "partial" : "ok",
    };
    const notes = [
      gap ? "빠진 공지가 있을 수 있음(목록 API 실패 또는 시간 부족): 다음 실행이나 npm run v2:backfill로 채움" : "",
      enrichErrors ? `CVE 보강 오류 ${enrichErrors}건` : "",
    ].filter(Boolean);
    if (runId) {
      await db.from("kisa_sync_runs").update({
        finished_at: new Date().toISOString(),
        source,
        fetched: result.fetched,
        notices_new: result.noticesNew,
        notices_changed: result.noticesChanged,
        enriched: result.enriched,
        enrich_errors: result.enrichErrors,
        pending_enrich: result.pendingEnrich,
        status: result.status,
        error: notes.length ? notes.join(", ") : null,
      }).eq("id", runId);
    }
    return result;
  } catch (e) {
    if (runId) {
      await db.from("kisa_sync_runs").update({
        finished_at: new Date().toISOString(),
        status: "error",
        error: (e as Error).message.slice(0, 300),
      }).eq("id", runId);
    }
    throw e;
  }
}
