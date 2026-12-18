-- v2: KISA(KNVD 보안공지) 병합 스키마
-- v1 테이블(kev_vulns, cve_enrichment, cve_summaries_ko, sync_runs)과 뷰(kev_dashboard_v)는 건드리지 않습니다.
-- 001_kev_schema.sql을 적용한 뒤 Supabase SQL Editor에 그대로 붙여 실행하세요. 여러 번 실행해도 안전합니다.

-- 1) KISA 보안공지 원본
create table if not exists public.kisa_notices (
  notice_id     text primary key,                 -- KNVD 공지 ID (주소의 id=...)
  idx           int,                              -- KNVD 일련번호
  title         text not null,
  url           text not null,
  published_at  timestamptz not null,
  vendor        text,                             -- 제목에서 뽑은 벤더 (예: "Fortinet")
  products      text[] not null default '{}',     -- 본문 표의 제품명
  area          text not null,                    -- 인프라 영역 키 (lib/areas.ts + lib/v2/areas-kr.ts)
  cves          text[] not null default '{}',     -- 본문에서 뽑은 CVE 목록
  content       text,                             -- 본문(마크다운). WAF에 막히면 비워 저장
  content_hash  text not null,                    -- 제목+본문 해시: 변경 감지용
  first_seen_at timestamptz not null default now(),
  updated_at    timestamptz not null default now()
);
create index if not exists kisa_notices_published_idx on public.kisa_notices (published_at desc);

-- 2) 공지-CVE 연결 (CVE로 KEV와 합치기 위한 색인)
create table if not exists public.kisa_notice_cves (
  notice_id text not null references public.kisa_notices (notice_id) on delete cascade,
  cve_id    text not null,
  primary key (notice_id, cve_id)
);
create index if not exists kisa_notice_cves_cve_idx on public.kisa_notice_cves (cve_id);

-- 3) KEV에 없는 KISA CVE의 공식 레코드 보강 (cve_enrichment와 같은 형태, kev_vulns 참조 없음)
create table if not exists public.kisa_cve_enrichment (
  cve_id        text primary key,
  status        text not null check (status in ('ok', 'not_found', 'error')),
  published     date,
  cve_updated   timestamptz,
  title         text,
  description   text,
  cvss_score    numeric(3, 1),
  cvss_severity text,
  cvss_vector   text,
  cvss_version  text,
  attack_vector text,
  affected      text,
  fixed         text,
  error         text,
  fetched_at    timestamptz not null default now()
);

-- 4) v2 수집 이력 (trigger: cron / manual / backfill)
create table if not exists public.kisa_sync_runs (
  id             bigint generated always as identity primary key,
  started_at     timestamptz not null default now(),
  finished_at    timestamptz,
  trigger        text,
  source         text,                            -- api 또는 rss
  fetched        int,
  notices_new    int,
  notices_changed int,
  enriched       int,
  enrich_errors  int,
  pending_enrich int,
  status         text not null default 'running' check (status in ('running', 'ok', 'partial', 'error')),
  error          text
);
create index if not exists kisa_sync_runs_started_idx on public.kisa_sync_runs (started_at desc);

-- 5) RLS: 누구나 읽기만 가능, 쓰기는 secret(service_role) 키로만
alter table public.kisa_notices        enable row level security;
alter table public.kisa_notice_cves    enable row level security;
alter table public.kisa_cve_enrichment enable row level security;
alter table public.kisa_sync_runs      enable row level security;

drop policy if exists "public read" on public.kisa_notices;
drop policy if exists "public read" on public.kisa_notice_cves;
drop policy if exists "public read" on public.kisa_cve_enrichment;
drop policy if exists "public read" on public.kisa_sync_runs;

create policy "public read" on public.kisa_notices        for select to anon, authenticated using (true);
create policy "public read" on public.kisa_notice_cves    for select to anon, authenticated using (true);
create policy "public read" on public.kisa_cve_enrichment for select to anon, authenticated using (true);
create policy "public read" on public.kisa_sync_runs      for select to anon, authenticated using (true);

-- 6) 화면 조회용 뷰
-- 공지별 CVE 상세: KEV에 있는 CVE는 v1 보강(cve_enrichment), 없는 CVE는 kisa_cve_enrichment를 씁니다.
create or replace view public.kisa_notice_cve_v
with (security_invoker = true) as
select
  l.notice_id,
  l.cve_id,
  (k.cve_id is not null)                         as in_kev,
  coalesce(e.status, ke.status)                  as status,
  coalesce(e.cvss_score, ke.cvss_score)          as cvss_score,
  coalesce(e.cvss_severity, ke.cvss_severity)    as cvss_severity,
  coalesce(e.attack_vector, ke.attack_vector)    as attack_vector,
  coalesce(e.title, ke.title, k.vuln_name)       as title
from public.kisa_notice_cves l
left join public.kev_vulns k            on k.cve_id = l.cve_id
left join public.cve_enrichment e       on e.cve_id = l.cve_id and k.cve_id is not null
left join public.kisa_cve_enrichment ke on ke.cve_id = l.cve_id and k.cve_id is null;

-- 공지별 집계: 목록 화면은 CVE 상세 대신 이 값만 받습니다 (공지 하나에 CVE가 1,000개를 넘기도 합니다).
create or replace view public.kisa_notice_stats_v
with (security_invoker = true) as
select
  notice_id,
  count(*)::int                                                         as cve_count,
  (count(*) filter (where in_kev))::int                                 as kev_count,
  max(cvss_score) filter (where not in_kev)                             as max_cvss,
  (array_agg(attack_vector order by cvss_score desc nulls last) filter (where not in_kev))[1] as top_attack_vector,
  (count(*) filter (where not in_kev and cvss_score >= 9))::int         as critical_count
from public.kisa_notice_cve_v
group by notice_id;

grant select on public.kisa_notice_cve_v   to anon, authenticated;
grant select on public.kisa_notice_stats_v to anon, authenticated;
