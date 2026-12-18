// v2: KISA 보안취약점 정보포털(KNVD) 보안공지 수집
// 1차: 포털 화면이 쓰는 목록 API (본문 전체, 페이지 이동 가능, 공식 문서는 없음)
// 2차: 공식 RSS (최근 10건만 제공). 목록 API가 실패하거나 형식이 바뀌면 RSS로 받습니다.
import { createHash } from "node:crypto";
import { classifyKisa } from "./areas-kr";

const BASE = "https://knvd.krcert.or.kr";
export const KISA_LIST_API = `${BASE}/api/core/pu/view/vuln-notice/get`;
export const KISA_RSS = `${BASE}/rss/security/notice`;
const UA = "kev-infra-dashboard/2.0";

export type KisaNotice = {
  notice_id: string;
  idx: number | null;
  title: string;
  url: string;
  published_at: string;
  vendor: string | null;
  products: string[];
  area: string;
  cves: string[];
  content: string | null;
  content_hash: string;
};

export const noticeUrl = (id: string) => `${BASE}/info/vuln/notice/detail?id=${id}`;

/** KISA가 CISA KEV 발표를 그대로 옮겨 실은 공지. 국내 독자 정보가 아니므로 '둘 다' 판정에서 뺍니다. */
export const isCisaRelay = (title: string) => /CISA/i.test(title);

const ENTITIES: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " " };
function decodeEntities(s: string): string {
  return s.replace(/&(#x?[0-9a-f]+|[a-z]+);/gi, (m, e: string) => {
    if (e[0] === "#") {
      const n = e[1].toLowerCase() === "x" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return Number.isFinite(n) ? String.fromCodePoint(n) : m;
    }
    return ENTITIES[e.toLowerCase()] ?? m;
  });
}

/** 본문을 화면용 마크다운으로 정리합니다: <br> 제거, \[1\] 같은 이스케이프 해제, 줄 끝 공백 정리. */
export function cleanContent(raw: string): string {
  return raw
    .replace(/<br\s*\/?>/gi, "")
    .replace(/<\/?[a-z][^>]*>/gi, "")
    .replace(/\\([[\]()*_#|])/g, "$1")
    .replace(/[ \t]+$/gm, "")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

export function extractCves(text: string): string[] {
  return [...new Set((text.match(/CVE-\d{4}-\d{4,}/gi) ?? []).map((c) => c.toUpperCase()))].sort();
}

/** "Fortinet 제품 보안 업데이트 권고" → "Fortinet" */
export function vendorFromTitle(title: string): string | null {
  const m = title.match(/^\s*(.+?)\s*(?:社\s*)?(?:의\s*)?(?:다수\s*)?제품\s/);
  return m ? m[1].trim() : null;
}

/** 본문 마크다운 표에서 '제품명' 열 값을 모읍니다. */
export function productsFromContent(content: string, limit = 10): string[] {
  const out: string[] = [];
  let col = -1;
  for (const line of content.split("\n")) {
    const t = line.trim();
    if (!t.startsWith("|")) {
      col = -1;
      continue;
    }
    const cells = t.replace(/^\||\|$/g, "").split("|").map((c) => c.trim());
    if (col < 0) {
      col = cells.findIndex((c) => /제품명|^제품$/.test(c));
      continue;
    }
    if (cells.every((c) => /^:?-{2,}:?$/.test(c))) continue;
    const v = cells[col];
    if (v && !/^CVE-/i.test(v) && !out.includes(v)) out.push(v);
  }
  return out.slice(0, limit);
}

/** KNVD 공지 ID는 MongoDB ObjectId라 앞 8자리가 등록 시각(초)입니다. */
export function timeFromId(id: string): string | null {
  if (!/^[0-9a-f]{24}$/i.test(id)) return null;
  return new Date(parseInt(id.slice(0, 8), 16) * 1000).toISOString();
}

export function toNotice(n: { id: string; idx?: number | null; title: string; content: string; published?: string | null }): KisaNotice {
  const title = decodeEntities(n.title).trim();
  const content = cleanContent(decodeEntities(n.content ?? ""));
  const vendor = vendorFromTitle(title);
  const products = productsFromContent(content);
  return {
    notice_id: n.id,
    idx: n.idx ?? null,
    title,
    url: noticeUrl(n.id),
    published_at: n.published ?? timeFromId(n.id) ?? new Date().toISOString(),
    vendor,
    products,
    area: classifyKisa(vendor, products, title),
    cves: extractCves(`${title}\n${content}`),
    content: content || null,
    // RSS와 목록 API의 줄바꿈 차이로 해시가 바뀌지 않도록 공백을 하나로 모아 해시합니다.
    content_hash: createHash("sha256").update(`${title}\n${content}`.replace(/\s+/g, " ")).digest("hex").slice(0, 32),
  };
}

type ApiItem = { id?: string; idx?: number; title?: string; content?: string; show_web?: string };
type ApiRes = { resType?: string; resMsg?: string; resList?: ApiItem[] };

async function postJson<T>(url: string, body: unknown, timeoutMs = 30_000): Promise<T> {
  const res = await fetch(url, {
    method: "POST",
    headers: { "user-agent": UA, "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(timeoutMs),
    cache: "no-store",
  });
  if (!res.ok) throw new Error(`HTTP ${res.status} ${url}`);
  return (await res.json()) as T;
}

/** 목록 API 한 페이지 (최신순). skip은 건너뛸 건수입니다. */
export async function fetchKisaPage(skip: number, limit: number): Promise<KisaNotice[]> {
  const body = {
    sortBy: "_id", searchOption: "TITLE", content: "", collectionType: "VULNOTICE", tabs: "ko",
    skipCount: skip, limit, nextKey: "", preKey: "",
  };
  const j = await postJson<ApiRes>(KISA_LIST_API, body, 120_000);
  if (j.resType !== "RES_OK" || !Array.isArray(j.resList)) throw new Error(`KISA 목록 API 응답 이상: ${j.resType ?? "?"} ${j.resMsg ?? ""}`.trim());
  return j.resList
    .filter((x) => x.id && x.title && x.show_web !== "N")
    .slice(0, limit) // 화면용 API는 다음 페이지 확인용으로 1건을 더 줄 수 있습니다.
    .map((x) => toNotice({ id: x.id!, idx: x.idx ?? null, title: x.title!, content: x.content ?? "" }));
}

export async function fetchKisaRss(): Promise<KisaNotice[]> {
  const res = await fetch(KISA_RSS, { headers: { "user-agent": UA }, signal: AbortSignal.timeout(30_000), cache: "no-store" });
  if (!res.ok) throw new Error(`HTTP ${res.status} ${KISA_RSS}`);
  const xml = await res.text();
  const tag = (s: string, name: string) => s.match(new RegExp(`<${name}>([\\s\\S]*?)</${name}>`))?.[1]?.replace(/^<!\[CDATA\[|\]\]>$/g, "") ?? "";
  return xml
    .split("<item>")
    .slice(1)
    .map((it) => {
      const id = tag(it, "link").match(/[?&]id=([0-9a-z]+)/i)?.[1];
      const pub = Date.parse(tag(it, "pubDate"));
      return id ? toNotice({ id, title: tag(it, "title"), content: tag(it, "description"), published: Number.isFinite(pub) ? new Date(pub).toISOString() : null }) : null;
    })
    .filter((n): n is KisaNotice => n !== null);
}

export type FetchResult = { notices: KisaNotice[]; source: "api" | "rss" | "rss+api"; gap: boolean };

/**
 * 공지를 최신순으로 받습니다.
 * - preferRss(매일 수집): RSS(최근 10건)를 먼저 받고, 저장된 최신 공지(latestKnownIso)와 RSS 사이에 빈 구간이 있을 때만
 *   목록 API로 채웁니다. 목록 API는 공지 1건에 약 3초가 걸려(2026-12-18 측정) 꼭 필요할 때만 씁니다.
 * - 그 밖(백필): 목록 API로 sinceIso까지 받습니다.
 * gap=true는 빠졌을 수 있는 공지가 있다는 뜻입니다(목록 API 실패나 시간 부족).
 */
export async function fetchKisaNotices(opts: {
  sinceIso: string;
  maxPages: number;
  pageSize?: number;
  latestKnownIso?: string | null;
  preferRss?: boolean;
  keepGoing?: () => boolean;
  log?: (m: string) => void;
}): Promise<FetchResult> {
  const log = opts.log ?? (() => {});
  const since = (n: KisaNotice) => n.published_at >= opts.sinceIso;

  let rss: KisaNotice[] | null = null;
  if (opts.preferRss) {
    try {
      rss = await fetchKisaRss();
      const oldest = rss.reduce((m, n) => (n.published_at < m ? n.published_at : m), "9999");
      const floor = opts.latestKnownIso && opts.latestKnownIso > opts.sinceIso ? opts.latestKnownIso : opts.sinceIso;
      log(`KISA RSS ${rss.length}건 (가장 오래된 공지 ${oldest.slice(0, 16)}, 기준 ${floor.slice(0, 16)})`);
      if (rss.length && oldest <= floor) return { notices: rss.filter(since), source: "rss", gap: false };
      const api = await pagesUntil(floor, opts, log);
      return { notices: dedupe([...api.notices, ...rss]).filter(since), source: "rss+api", gap: api.gap };
    } catch (e) {
      if (rss) {
        log(`KISA 목록 API 실패, RSS만 처리: ${(e as Error).message}`);
        return { notices: rss.filter(since), source: "rss", gap: true };
      }
      log(`KISA RSS 실패, 목록 API로 전환: ${(e as Error).message}`);
    }
  }
  try {
    const api = await pagesUntil(opts.sinceIso, opts, log);
    return { notices: api.notices.filter(since), source: "api", gap: api.gap };
  } catch (e) {
    log(`KISA 목록 API 실패, RSS로 전환: ${(e as Error).message}`);
    const r = rss ?? (await fetchKisaRss());
    return { notices: r.filter(since), source: "rss", gap: true };
  }
}

/** 목록 API를 floorIso보다 오래된 공지가 나올 때까지 받습니다. 중간에 실패하거나 시간이 모자라면 받은 만큼 돌려줍니다. */
async function pagesUntil(
  floorIso: string,
  opts: { maxPages: number; pageSize?: number; keepGoing?: () => boolean },
  log: (m: string) => void,
): Promise<{ notices: KisaNotice[]; gap: boolean }> {
  const size = opts.pageSize ?? 10;
  const out: KisaNotice[] = [];
  for (let page = 0; page < opts.maxPages; page++) {
    if (opts.keepGoing && !opts.keepGoing()) {
      log(`시간 부족으로 목록 API ${page}페이지에서 멈춤`);
      return { notices: dedupe(out), gap: true };
    }
    let items: KisaNotice[];
    try {
      items = await fetchKisaPage(page * size, size);
    } catch (e) {
      if (!out.length) throw e;
      log(`KISA 목록 API ${page + 1}페이지 실패, 받은 ${out.length}건만 처리: ${(e as Error).message}`);
      return { notices: dedupe(out), gap: true };
    }
    out.push(...items);
    const last = items[items.length - 1]?.published_at ?? "";
    log(`KISA 목록 API ${page + 1}페이지: ${items.length}건 (마지막 ${last.slice(0, 10)})`);
    if (items.length < size || last < floorIso) return { notices: dedupe(out), gap: false };
  }
  return { notices: dedupe(out), gap: true };
}

function dedupe(list: KisaNotice[]): KisaNotice[] {
  const m = new Map<string, KisaNotice>();
  for (const n of list) m.set(n.notice_id, n);
  return [...m.values()];
}
