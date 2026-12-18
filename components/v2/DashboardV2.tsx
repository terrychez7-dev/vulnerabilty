"use client";

import { useEffect, useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import type { Item, NoticeCve, NoticeLite } from "@/lib/v2/merge";
import { PRIORITY_NAME } from "@/lib/v2/merge";

export type V2Sync = {
  kev: { finished_at: string | null; catalog_version: string | null; status: string } | null;
  kisa: { finished_at: string | null; source: string | null; status: string } | null;
};

type Props = {
  items: Item[];
  days: number;
  since: string;
  initialArea: string;
  initialSrc: string;
  initialItem: string | null;
  periods: number[];
  areas: { key: string; name: string }[];
  sync: V2Sync;
};

const DAY = 86_400_000;
const fmt = new Intl.NumberFormat("ko-KR");
const SRC_NAME: Record<string, string> = { all: "전체", both: "KEV + KISA", kev: "KEV 등재", kisa: "KISA 공지만" };
const isRelay = (t: string) => /CISA/i.test(t);
const sevTone = (s: number | null) => (s == null ? "" : s >= 9 ? "bad" : s >= 7 ? "warn" : "");

function dueInfo(due: string | null, today: number | null): { text: string; tone: string } {
  if (!due || today == null) return { text: "—", tone: "mut" };
  const d = Math.round((Date.parse(due) - today) / DAY);
  if (d < 0) return { text: `기한 경과 ${-d}일`, tone: "bad" };
  if (d === 0) return { text: "오늘 마감", tone: "bad" };
  return { text: `D-${d}`, tone: d <= 3 ? "warn" : "mut" };
}

function matchSrc(it: Item, src: string) {
  if (src === "both") return it.priority === 1;
  if (src === "kev") return it.kind === "kev";
  if (src === "kisa") return it.kind === "kisa";
  return true;
}

export default function DashboardV2({ items, days, since, initialArea, initialSrc, initialItem, periods, areas, sync }: Props) {
  const router = useRouter();
  const areaName = useMemo(() => Object.fromEntries(areas.map((a) => [a.key, a.name])), [areas]);
  const [area, setArea] = useState(initialArea);
  const [src, setSrc] = useState(initialSrc);
  const [q, setQ] = useState("");
  const [selected, setSelected] = useState<string | null>(initialItem);
  const [today, setToday] = useState<number | null>(null);

  useEffect(() => {
    const n = new Date();
    setToday(Date.UTC(n.getFullYear(), n.getMonth(), n.getDate()));
  }, []);

  const inArea = useMemo(() => items.filter((r) => area === "all" || r.area === area), [items, area]);
  const shown = useMemo(() => {
    const s = q.trim().toLowerCase();
    return inArea
      .filter((r) => matchSrc(r, src))
      .filter(
        (r) =>
          !s ||
          [r.key, r.vendor, r.product, r.title, ...r.notices.flatMap((n) => [n.title, ...n.cves])]
            .join(" ")
            .toLowerCase()
            .includes(s),
      );
  }, [inArea, src, q]);

  const current = shown.find((r) => r.key === selected) ?? shown[0] ?? null;
  const currentKey = current?.key ?? null;

  useEffect(() => {
    const u = new URL(window.location.href);
    u.searchParams.set("days", String(days));
    u.searchParams.set("area", area);
    u.searchParams.set("src", src);
    if (selected && selected === currentKey) u.searchParams.set("item", selected);
    else u.searchParams.delete("item");
    window.history.replaceState(null, "", u.toString());
  }, [area, src, selected, currentKey, days]);

  const kpi = useMemo(
    () => ({
      both: inArea.filter((r) => r.priority === 1).length,
      kev: inArea.filter((r) => r.kind === "kev").length,
      kisa: inArea.filter((r) => r.kind === "kisa").length,
      kisaCritical: inArea.filter((r) => r.kind === "kisa" && (r.cvss ?? 0) >= 9).length,
      overdue:
        today == null ? null : inArea.filter((r) => r.kev?.due_date && Date.parse(r.kev.due_date) < today).length,
    }),
    [inArea, today],
  );

  const areaCounts = useMemo(() => {
    const m = new Map<string, { kev: number; kisa: number }>();
    items.forEach((r) => {
      const c = m.get(r.area) ?? { kev: 0, kisa: 0 };
      c[r.kind]++;
      m.set(r.area, c);
    });
    return [...m.entries()].sort((a, b) => b[1].kev + b[1].kisa - (a[1].kev + a[1].kisa));
  }, [items]);
  const maxCount = Math.max(1, ...areaCounts.map(([, c]) => c.kev + c.kisa));
  const scopeName = area === "all" ? "전체 인프라" : areaName[area];
  const go = (d: number) => router.push(`/v2?days=${d}&area=${area}&src=${src}`);

  return (
    <main className="wrap wide">
      <header>
        <p className="ver">
          v2 · KEV + KISA <a href="/">v1 화면(KEV만) 보기</a>
        </p>
        <h1>인프라 취약점 위협 현황</h1>
        <p className="sub">
          최근 {days}일({since} 이후) CISA KEV 신규 등재와 KISA 보안공지 기준
          {sync.kev?.finished_at ? `, KEV 동기화 ${new Date(sync.kev.finished_at).toLocaleString("ko-KR")}` : ""}
          {sync.kisa?.finished_at ? `, KISA 동기화 ${new Date(sync.kisa.finished_at).toLocaleString("ko-KR")}` : ", KISA 동기화 기록 없음"}
          {sync.kisa?.status === "partial" ? " (일부 공지 누락 가능)" : ""}
        </p>
        <p className="take">
          {scopeName}에서 실제 악용이 확인된(KEV) 항목은 {fmt.format(kpi.kev)}건이고, 그중 KISA도 공지한 <b>최우선</b> 항목은{" "}
          {fmt.format(kpi.both)}건입니다. KEV에는 없지만 KISA가 공지한 건은 {fmt.format(kpi.kisa)}건
          {kpi.kisaCritical ? `(CVSS 9.0 이상 ${kpi.kisaCritical}건)` : ""}입니다.
          {kpi.overdue ? ` CISA 조치기한이 지난 KEV 항목도 ${kpi.overdue}건 있습니다.` : ""}
        </p>
      </header>

      <div className="filters">
        <label>
          기간
          <select value={days} onChange={(e) => go(Number(e.target.value))}>
            {periods.map((p) => (
              <option key={p} value={p}>
                최근 {p}일
              </option>
            ))}
          </select>
        </label>
        <label>
          출처
          <select value={src} onChange={(e) => { setSrc(e.target.value); setSelected(null); }}>
            {Object.entries(SRC_NAME).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </select>
        </label>
        <label>
          영역
          <select value={area} onChange={(e) => { setArea(e.target.value); setSelected(null); }}>
            <option value="all">전체 인프라</option>
            {areas.map((a) => (
              <option key={a.key} value={a.key}>
                {a.name}
              </option>
            ))}
          </select>
        </label>
      </div>

      <section className="tiles" aria-label="핵심 지표">
        <Tile label="최우선" value={kpi.both} note="KEV 등재(실제 악용)이면서 KISA도 공지한 건" tone={kpi.both ? "bad" : ""} onClick={() => setSrc("both")} />
        <Tile label="KEV 등재" value={kpi.kev} note="실제 악용이 확인되어 KEV에 오른 건" onClick={() => setSrc("kev")} />
        <Tile label="KISA 공지만" value={kpi.kisa} note="KEV에는 없고 KISA가 공지한 건(공지 단위)" onClick={() => setSrc("kisa")} />
        <Tile label="KISA CVSS 9.0 이상" value={kpi.kisaCritical} note="KISA 공지만 중 최고 CVSS가 치명 등급인 건" tone={kpi.kisaCritical ? "warn" : ""} />
        <Tile label="KEV 조치기한 경과" value={kpi.overdue} note="CISA 조치기한이 오늘 기준으로 지난 건" tone={kpi.overdue ? "bad" : ""} />
      </section>

      <details className="card fold">
        <summary>
          <h2>인프라 영역별 건수</h2>
          <span className="mut small">
            {areaCounts.length}개 영역 · 지금 보는 영역: {scopeName}
          </span>
        </summary>
        <p className="note">같은 기간 통합 목록을 영역별로 셌습니다. 진한 막대는 KEV, 옅은 막대는 KISA 공지만입니다. 막대를 누르면 그 영역으로 바뀝니다.</p>
        <div className="bars">
          <button className={`bar ${area === "all" ? "on" : ""}`} onClick={() => { setArea("all"); setSelected(null); }}>
            <span className="t">전체 인프라</span>
            <span className="track">
              <span>
                KEV {fmt.format(items.filter((r) => r.kind === "kev").length)} · KISA {fmt.format(items.filter((r) => r.kind === "kisa").length)}
              </span>
            </span>
          </button>
          {areaCounts.map(([k, c]) => (
            <button key={k} className={`bar ${k === area ? "on" : ""}`} onClick={() => { setArea(k); setSelected(null); }}>
              <span className="t">{areaName[k] ?? k}</span>
              <span className="track">
                <span className="fill" style={{ width: `${(c.kev / maxCount) * 100}%` }} />
                <span className="fill kisa" style={{ width: `${(c.kisa / maxCount) * 100}%` }} />
                <span>
                  KEV {fmt.format(c.kev)} · KISA {fmt.format(c.kisa)}
                </span>
              </span>
            </button>
          ))}
        </div>
      </details>

      <div className="split">
        <section className="card list">
          <h2>통합 목록</h2>
          <p className="note">
            최우선(KEV + KISA) → 높음(KEV만) → 보통(KISA만) 순, 같은 등급은 최신순입니다. KISA가 CISA 발표를 옮겨 실은 공지는 국내 독자 공지로 세지 않습니다.
            KISA 행은 공지 하나가 한 행입니다. 행을 누르면 오른쪽에 상세가 열립니다.
          </p>
          <div className="tools">
            <input type="search" placeholder="CVE, 제품, 공지 제목 검색" aria-label="검색" value={q} onChange={(e) => setQ(e.target.value)} />
            <span className="mut small">{fmt.format(shown.length)}건</span>
          </div>
          <div className="scroll list-scroll">
            <table>
              <thead>
                <tr>
                  <th>우선순위</th>
                  <th>CVE / 공지</th>
                  <th>내용</th>
                  <th className="r">CVSS</th>
                  <th>날짜</th>
                  <th>상태</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((r) => {
                  const on = currentKey === r.key;
                  const due = r.kev ? dueInfo(r.kev.due_date, today) : null;
                  const product = [r.vendor, r.product].filter(Boolean).join(" ");
                  return (
                    <tr
                      key={r.key}
                      className={on ? "on" : ""}
                      tabIndex={0}
                      aria-selected={on}
                      onClick={() => setSelected(r.key)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          setSelected(r.key);
                        }
                      }}
                    >
                      <td className="nw">
                        <span className={`pri p${r.priority}`}>{PRIORITY_NAME[r.priority]}</span>
                        <span className="cell-sub"><Sources item={r} /></span>
                      </td>
                      <td className="id">{r.kind === "kev" ? r.key : `KISA ${r.notices[0].idx ?? ""}`}</td>
                      <td>
                        <span className="ttl" title={r.title}>{r.title}</span>
                        <span className="cell-sub">
                          {product || "—"}
                          {area === "all" ? ` · ${areaName[r.area] ?? r.area}` : ""}
                        </span>
                      </td>
                      <td className={`r ${sevTone(r.cvss)}`}>{r.cvss ?? "—"}</td>
                      <td className="nw">{r.date}</td>
                      <td className={`nw ${due?.tone ?? "mut"}`}>
                        {due ? due.text : r.cveCount ? `CVE ${fmt.format(r.cveCount)}개` : "CVE 없음"}
                      </td>
                    </tr>
                  );
                })}
                {!shown.length && (
                  <tr>
                    <td colSpan={6} className="mut">
                      조건에 맞는 항목이 없습니다. 기간을 늘리거나 출처·영역을 바꿔 보세요.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>

        {/* key로 항목이 바뀔 때마다 상세 패널의 스크롤을 맨 위로 되돌립니다. */}
        <div className="side" key={currentKey ?? "none"}>
          {current ? (
            current.kind === "kev" ? (
              <KevDetail it={current} today={today} areaName={areaName[current.area] ?? current.area} />
            ) : (
              <KisaDetail it={current} areaName={areaName[current.area] ?? current.area} />
            )
          ) : (
            <section className="card">
              <p className="mut">왼쪽 목록에서 항목을 선택하세요.</p>
            </section>
          )}
        </div>
      </div>

      <footer>
        출처: CISA Known Exploited Vulnerabilities 카탈로그, KISA 보안취약점 정보포털(KNVD) 보안공지, CVE 공식 레코드(CVEProject/cvelistV5).
        KEV 항목의 한국어 요약은 Claude가 원문을 바탕으로 생성했고, KISA 공지는 원문 그대로입니다. 영역 분류는 제품명 규칙에 따른 자동 분류입니다.
        실제 패치 버전은 각 벤더 공지로 최종 확인하세요.
      </footer>
    </main>
  );
}

function Tile({ label, value, note, tone = "", onClick }: { label: string; value: number | null; note: string; tone?: string; onClick?: () => void }) {
  const body = (
    <>
      <div className="l">{label}</div>
      <b className={tone}>{value == null ? "—" : fmt.format(value)}</b>
      <div className="n">{note}</div>
    </>
  );
  return onClick ? (
    <button type="button" className="tile tile-btn" onClick={onClick}>
      {body}
    </button>
  ) : (
    <div className="tile">{body}</div>
  );
}

function Sources({ item }: { item: Item }) {
  const own = item.notices.some((n) => !isRelay(n.title));
  return (
    <>
      {item.kev && <span className="badge kev">KEV</span>}
      {(item.kind === "kisa" || own) && <span className="badge kisa">KISA</span>}
    </>
  );
}

type NoticeDetail = { content: string | null; cves: NoticeCve[] };

/** 공지 본문과 CVE 상세를 필요할 때 받습니다 (/api/v2/notice). */
function useNoticeDetail(id: string | null) {
  const [state, setState] = useState<{ id: string; data: NoticeDetail | null; error: boolean } | null>(null);
  useEffect(() => {
    if (!id) return;
    let alive = true;
    fetch(`/api/v2/notice?id=${id}`)
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error(String(r.status)))))
      .then((data: NoticeDetail) => alive && setState({ id, data, error: false }))
      .catch(() => alive && setState({ id, data: null, error: true }));
    return () => {
      alive = false;
    };
  }, [id]);
  if (!id || state?.id !== id) return { loading: !!id, data: null, error: false };
  return { loading: false, data: state.data, error: state.error };
}

function NoticeList({ notices }: { notices: NoticeLite[] }) {
  return (
    <ul className="notices">
      {notices.map((n) => (
        <li key={n.notice_id}>
          <span className="mut">{n.published_at.slice(0, 10)}</span>{" "}
          <a href={n.url} target="_blank" rel="noopener noreferrer">
            {n.title}
          </a>
          {isRelay(n.title) && <span className="mut small"> (CISA 발표 재공유)</span>}
        </li>
      ))}
    </ul>
  );
}

/** KISA 공지 본문(마크다운 일부: □ 제목, 표, 문단)을 간단히 그립니다. */
function NoticeBody({ content }: { content: string | null | undefined }) {
  if (!content) return <p className="mut">본문을 저장하지 못했습니다. 공지 원문 링크를 확인하세요.</p>;
  const blocks: ({ t: "p"; s: string } | { t: "h"; s: string } | { t: "table"; rows: string[][] })[] = [];
  for (const raw of content.split("\n")) {
    const line = raw.trim();
    if (!line) continue;
    if (line.startsWith("|")) {
      const cells = line.replace(/^\||\|$/g, "").split("|").map((c) => c.trim());
      if (cells.every((c) => /^:?-{2,}:?$/.test(c))) continue;
      const last = blocks[blocks.length - 1];
      if (last?.t === "table") last.rows.push(cells);
      else blocks.push({ t: "table", rows: [cells] });
    } else if (line.startsWith("□")) blocks.push({ t: "h", s: line.replace(/^□\s*/, "") });
    else blocks.push({ t: "p", s: line });
  }
  return (
    <div className="nbody">
      {blocks.map((b, i) =>
        b.t === "h" ? (
          <h4 key={i}>{b.s}</h4>
        ) : b.t === "p" ? (
          <p key={i}>{b.s}</p>
        ) : (
          <div key={i} className="scroll nt">
            <table>
              <thead>
                <tr>{b.rows[0].map((c, j) => <th key={j}>{c}</th>)}</tr>
              </thead>
              <tbody>
                {b.rows.slice(1).map((r, j) => (
                  <tr key={j}>{r.map((c, k) => <td key={k}>{c}</td>)}</tr>
                ))}
              </tbody>
            </table>
          </div>
        ),
      )}
    </div>
  );
}

function KevDetail({ it, today, areaName }: { it: Item; today: number | null; areaName: string }) {
  const v = it.kev!;
  const due = dueInfo(v.due_date, today);
  const own = it.notices.filter((n) => !isRelay(n.title));
  return (
    <article className="card detail" aria-live="polite">
      <div className="d-head">
        <div className="d-id">
          {v.cve_id} <span className={`pri p${it.priority}`}>{PRIORITY_NAME[it.priority]}</span>
        </div>
        <div className="d-t">{v.title_ko ?? v.vuln_name}</div>
        <div className="chips">
          <span className="chip">{v.vendor} {v.product}</span>
          <span className="chip">
            CVSS <b className={sevTone(v.cvss_score)}>{v.cvss_score ?? "정보 없음"}</b> {v.cvss_severity ?? ""}
          </span>
          <span className="chip">공격 경로 {v.attack_vector ?? "—"}</span>
          <span className="chip">랜섬웨어 악용 {v.ransomware === "Known" ? "확인됨" : "미확인"}</span>
          <span className="chip">영역 {areaName}</span>
          <span className="chip">
            상태 <b className={due.tone}>{due.text}</b>
          </span>
        </div>
      </div>
      <div className="grid">
        <section className="sec">
          <h3>무엇이 문제인가</h3>
          {v.summary_ko ? <p>{v.summary_ko}</p> : <p className="mut">한국어 요약 대기 중입니다. 아래 원문을 참고하세요.</p>}
          <p className={v.summary_ko ? "en" : ""}>{v.short_description}</p>
        </section>
        <section className="sec">
          <h3>권장 조치</h3>
          {v.action_ko && <p>{v.action_ko}</p>}
          <p className={v.action_ko ? "en" : ""}>{v.required_action}</p>
          {v.fixed && <p className="en">수정 버전(이 버전 이상): {v.fixed}</p>}
        </section>
      </div>
      <dl className="dates">
        <dt>KEV 등재</dt>
        <dd>{v.date_added}</dd>
        <dt>CISA 조치기한</dt>
        <dd>{v.due_date ?? "—"}</dd>
        <dt>CVE 최초 공개</dt>
        <dd>{v.cve_published ?? "—"}</dd>
        <dt>KISA 공지</dt>
        <dd>{own.length ? `${own.length}건 (최근 ${own[0].published_at.slice(0, 10)})` : "없음"}</dd>
      </dl>
      <section className="sec">
        <h3>KISA 공지</h3>
        {it.notices.length ? (
          <>
            <NoticeList notices={it.notices} />
            {own[0] && <LazyNoticeBody key={own[0].notice_id} id={own[0].notice_id} />}
          </>
        ) : (
          <p className="mut">이 CVE를 다룬 KISA 공지가 아직 없습니다.</p>
        )}
      </section>
      <p className="en">
        <a href={`/?days=365&area=all&cve=${v.cve_id}`}>v1 화면에서 전체 상세 보기</a>
      </p>
    </article>
  );
}

function LazyNoticeBody({ id }: { id: string }) {
  const [open, setOpen] = useState(false);
  const d = useNoticeDetail(open ? id : null);
  return (
    <details className="nd" onToggle={(e) => setOpen((e.target as HTMLDetailsElement).open)}>
      <summary>최근 KISA 공지 본문 보기</summary>
      {d.loading ? <p className="mut">불러오는 중…</p> : d.error ? <p className="mut">본문을 불러오지 못했습니다.</p> : d.data && <NoticeBody content={d.data.content} />}
    </details>
  );
}

const CVE_SHOW = 200;

function KisaDetail({ it, areaName }: { it: Item; areaName: string }) {
  const n = it.notices[0];
  const d = useNoticeDetail(n.notice_id);
  const cves = d.data?.cves ?? [];
  return (
    <article className="card detail" aria-live="polite">
      <div className="d-head">
        <div className="d-id">
          KISA 공지 {n.idx ?? ""} <span className={`pri p${it.priority}`}>{PRIORITY_NAME[it.priority]}</span>
        </div>
        <div className="d-t">
          <a href={n.url} target="_blank" rel="noopener noreferrer">
            {n.title}
          </a>
        </div>
        <div className="chips">
          <span className="chip">공지일 {n.published_at.slice(0, 10)}</span>
          {n.vendor && <span className="chip">벤더 {n.vendor}</span>}
          <span className="chip">
            최고 CVSS <b className={sevTone(it.cvss)}>{it.cvss ?? "정보 없음"}</b>
          </span>
          <span className="chip">영역 {areaName}</span>
          <span className="chip">CVE {fmt.format(it.cveCount)}개{it.kevCount ? ` (KEV ${it.kevCount})` : ""}</span>
          {it.critical > 0 && <span className="chip">CVSS 9.0 이상 <b className="bad">{it.critical}</b></span>}
        </div>
      </div>
      {it.cveCount > 0 && (
        <section className="sec">
          <h3>공지에 포함된 CVE</h3>
          {d.loading && <p className="mut">불러오는 중…</p>}
          {d.error && <p className="mut">CVE 목록을 불러오지 못했습니다.</p>}
          {cves.length > 0 && (
            <div className="scroll nt">
              <table>
                <thead>
                  <tr>
                    <th>CVE</th>
                    <th className="r">CVSS</th>
                    <th>공격 경로</th>
                    <th>KEV</th>
                    <th>원문 제목</th>
                  </tr>
                </thead>
                <tbody>
                  {cves.slice(0, CVE_SHOW).map((c) => (
                    <tr key={c.cve_id}>
                      <td className="id">
                        <a href={`https://www.cve.org/CVERecord?id=${c.cve_id}`} target="_blank" rel="noopener noreferrer">
                          {c.cve_id}
                        </a>
                      </td>
                      <td className={`r ${sevTone(c.cvss_score)}`}>{c.cvss_score ?? "—"}</td>
                      <td className="nw">{c.attack_vector ?? "—"}</td>
                      <td className="nw">{c.in_kev ? <span className="badge kev">KEV 등재</span> : "—"}</td>
                      <td>{c.title ?? (c.status == null ? "보강 대기" : c.status === "not_found" ? "CVE 레코드 미공개" : "—")}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {cves.length > CVE_SHOW && (
            <p className="en">KEV 등재·CVSS 높은 순으로 {CVE_SHOW}개만 보입니다. 나머지 {fmt.format(cves.length - CVE_SHOW)}개는 공지 원문에서 확인하세요.</p>
          )}
        </section>
      )}
      <section className="sec">
        <h3>공지 본문</h3>
        {d.loading ? <p className="mut">불러오는 중…</p> : d.error ? <p className="mut">본문을 불러오지 못했습니다.</p> : d.data && <NoticeBody content={d.data.content} />}
      </section>
    </article>
  );
}
