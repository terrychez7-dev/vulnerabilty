# 작업 기록: KEV 인프라 취약점 대시보드

- 작성일: 2026-10-15 (최종 수정 2026-12-18, 8장 추가)
- 기준 문서: `PRD.md` (v1.1)
- 프로젝트 경로: `/Users/teslla/Desktop/CLAUDE/a/kev-dashboard-vercel`
- 원격 저장소: https://github.com/terrychez7-dev/vulnerabilty (push 완료)

## 1. 요약

PRD와 같은 폴더에 있던 `kev-dashboard-vercel.zip`에 PRD 기반 구현이 이미 대부분 들어 있었다. 그래서 처음부터 새로 만들지 않고, 압축을 풀어 PRD 요구사항과 하나씩 대조한 뒤 빠진 기능과 버그를 보완했다.

| 구분 | 결과 |
|---|---|
| 타입 검사 (`npm run typecheck`) | 통과 |
| 프로덕션 빌드 (`npm run build`) | 통과 |
| 보안 점검 (`npm audit`) | 취약점 0건 |
| KEV 실데이터 수집 | 성공 (카탈로그 2026.10.14, 1,745건) |
| CVE 보강 실데이터 | 성공 (CVE-2024-3400 → CVSS 10, 네트워크 / 없는 CVE → `not_found`) |
| Supabase 연동 | 2026-10-16 검증 완료 (6장) |
| Vercel 배포, 동기화 API | 2026-10-16 검증 완료 (6.6) |
| Vercel Cron 자동 실행 | 2026-10-19 검증 완료 (7장). 10/16~10/19 4회 연속 `ok` |
| Claude 요약 | **미검증**. 키 인증은 통과했으나 API 크레딧 부족으로 대기 중 (7.2) |

## 2. PRD 대비 보완 내용

### 2.1 요약 재생성 버그 수정 (F-SUM-03, N-07)

- **문제**: KEV 변경 감지 해시(`kev_hash`)에 영역 분류 결과가 포함되어 있었다. 분류 규칙만 바꿔도 모든 항목이 "변경"으로 처리되어, 최근 365일치 CVE 보강과 180일치 Claude 요약이 전부 다시 실행됐다. Claude API 비용이 크게 늘어나는 부분이다.
- **수정**: 해시는 KEV 원본 필드로만 만든다. 동기화 때 영역은 따로 비교해서, 분류만 바뀐 항목은 `area`만 다시 저장하고 `updated_at`은 그대로 둔다.
- **파일**: `lib/kev.ts`, `lib/sync.ts`

### 2.2 동기화 이력 보강 (F-SYNC-08, F-SUM-05)

- `sync_runs`에 컬럼 3개를 추가했다.
  - `kev_source`: 실제로 받은 주소 (cisa.gov 또는 GitHub 미러)
  - `enrich_errors`: CVE 보강 오류 건수
  - `summary_errors`: 요약 실패 건수
- 요약이나 보강이 실패한 실행은 상태를 `partial`로 남긴다.
- `error` 칸에 실패 건수와 `ANTHROPIC_API_KEY` 누락 여부를 기록한다.
- 이미 스키마를 적용한 DB에서도 실행되도록 `alter table ... add column if not exists` 구문을 넣었다.
- **파일**: `lib/sync.ts`, `supabase/migrations/001_kev_schema.sql`

### 2.3 동기화 API 인증 강화 (F-SYNC-04)

- `Authorization: Bearer <CRON_SECRET>` 비교를 `timingSafeEqual`로 바꿨다. 타이밍 공격을 막기 위한 것이다.
- **파일**: `app/api/sync/route.ts`

### 2.4 영역 분류 점검 도구와 규칙 보완 (F-AREA-03)

- `npm run area-report`를 새로 만들었다. DB 없이 KEV 피드를 직접 받아 아래 내용을 출력한다.
  - 영역별 건수 (전체 기간 / 최근 N일)
  - 미분류 비율과 목표(15% 이하) 충족 여부
  - 미분류 상위 벤더·제품 25개
- 규칙은 인프라 성격이 분명한 제품만 추가했다.

| 영역 | 추가한 제품 |
|---|---|
| 네트워크 | LoadMaster, DD-WRT, Fortinet Multiple Products |
| 운영·원격관리 | PaperCut |
| 미들웨어·서버 SW | Roundcube, Gitea, Starlette, Kestra, ownCloud, Nextcloud, MLflow, Ray, LiteLLM, Langflow |

- Fortinet은 "Multiple Products"로 한정했다. 벤더명 전체를 잡으면 FortiMail 같은 보안 제품까지 네트워크 영역으로 넘어가기 때문이다. 수정 후에도 보안 영역 건수(60건)는 그대로였다.
- 결과:

| 범위 | 수정 전 | 수정 후 |
|---|---|---|
| 전체 기간 미분류 | 394 / 1,745 (22.6%) | 353 / 1,745 (20.2%) |
| 최근 90일 미분류 | 26 / 98 (26.5%) | 12 / 98 (12.2%) — 목표 충족 |

- **파일**: `scripts/area-report.ts`, `lib/areas.ts`, `package.json`

### 2.5 상세 화면 보완 (F-UI-07, F-UI-09, F-SUM-06)

- 한국어 요약이 없으면 "한국어 요약 대기 중입니다. 아래 원문을 참고하세요."를 표시한다.
- 지원 종료 제품 판단: 기존에는 설명문의 "end-of-life"만 봤다. 이제 조치 문구와 notes까지 보고, "end of service/support", "EoL", "discontinue use" 같은 표현도 잡는다. 해당하면 주의 색으로 "예 (교체·사용 중단 검토)"를 표시한다.
- 영역을 바꿔 선택한 CVE가 목록에서 빠지면, 주소의 `?cve=` 값도 함께 지운다.
- 영역이 '전체 인프라'일 때 표가 10열이 되므로, 결과 없음 안내 행도 10칸을 차지하도록 고쳤다 (2026-10-15 재점검).
- **파일**: `components/Dashboard.tsx`

### 2.6 의존성 보안 (N-04)

- `next` 16.3.7에 high 등급 보안 권고가 있었다 (캐시 포이즈닝, SSRF 등).
- 공개 후 2주가 지난 패치 버전 16.3.8(2026-09-30 공개)로 올렸다. 이후 `npm audit` 결과는 0건이다.

### 2.7 문서

- README에 Node.js 20.9 이상 요구, `area-report` 사용법, `sync_runs` 추가 컬럼 설명을 반영했다.

## 3. PRD 요구사항 대응 현황

| 영역 | 요구사항 | 상태 |
|---|---|---|
| 수집·동기화 | F-SYNC-01 ~ 10 | 구현 (01~04, 07, 08 보완) |
| 영역 분류 | F-AREA-01 ~ 03 | 구현 (03 점검 도구 추가) |
| 한국어 요약 | F-SUM-01 ~ 06 | 구현 (03, 05, 06 보완) |
| 대시보드 | F-UI-01 ~ 12 | 구현 (07, 09 보완) |
| 비기능 | N-01 ~ 09 | 구현 (04 패치 반영). N-05 성능은 실데이터 연결 후 확인 필요 |
| v2 후보 | 자산 대조, 알림 등 | 범위 밖 (PRD 2.2, 10장) |

## 4. 저장소 작업

| 단계 | 내용 |
|---|---|
| `git init` | `kev-dashboard-vercel/`에 저장소 생성, 브랜치 `main` |
| `.gitignore` | `.DS_Store` 추가 (macOS 자동 생성 파일 제외) |
| 커밋 `63cfbba` | KEV 인프라 취약점 대시보드 v1 구현 (23개 파일) |
| 원격 연결 | `origin` = https://github.com/terrychez7-dev/vulnerabilty.git |
| 커밋 `69cc0c6` | 원격의 자동 생성 README 커밋(`fa325f3`)을 이력 보존하며 병합, 프로젝트 README 유지 |
| push (2026-10-15) | **실패**: 이 Mac에 GitHub 인증 정보가 없음 → 2026-10-16 해결 (6.1) |

## 5. 남은 일 (2026-10-16 기준)

1. ~~Node.js 설치~~: 완료 (6.7)
2. ~~GitHub push~~: 완료 (6.1)
3. ~~Supabase 구성 (M1)~~: 완료 (6.2)
4. **최초 백필과 검증 (M2)**: KEV 저장과 CVE 보강은 완료했다 (6.3). 남은 일은 API 크레딧을 충전한 뒤 `npm run backfill`로 한국어 요약을 만들고 품질을 샘플링하는 것이다 (7.2).
5. **Vercel 배포 (M3)**: 배포와 동기화 API 확인은 완료했다 (6.6). 남은 일은 다음과 같다.
   - ~~Cron 등록과 자동 실행 확인~~: 완료 (7장)
   - 1주 시범 운영을 한다 (2026-10-16 시작).
6. **PRD 미결 사항 (12장)**: Vercel 플랜, 요약 모델과 `SUMMARY_DAYS`, 운영 도메인을 결정한다.

## 6. 2026-10-16 작업

### 6.1 Git 설정과 GitHub push

- 전역 git 설정을 `user.name = terrychez7-dev`로 바꿨다. 이메일과 기본 브랜치(`main`)는 그대로다.
- 사용자가 터미널에서 토큰으로 push했지만 `rejected (fetch first)`로 거부됐다.
  - 원인: GitHub 저장소가 2026-10-15 23:48 KST에 다시 만들어져 있었다. 원격에는 부모가 없는 새 초기 커밋 `38b7ab7`(README 2줄) 하나만 있었다.
  - 이 README 내용은 기존 `fa325f3`과 같아서, 덮어써도 잃는 내용이 없었다.
- 사용자 결정에 따라 `--force-with-lease=main:38b7ab7`로 강제 push했다. 그 사이 원격이 바뀌었다면 거부되도록 한 것이다.
- 이후 push는 Keychain에 저장된 토큰으로 바로 된다.

| 커밋 | 내용 |
|---|---|
| `ef7596b` | 목록 '결과 없음' 행이 전체 영역 보기(10열)에서 모든 열을 차지하도록 수정 |
| `50320a0` | `WORKLOG.md` 추가 |
| `ec2ab22` | CVE 보강 저장이 WAF에 막혀도 동기화가 멈추지 않도록 수정 (6.3) |

### 6.2 Supabase 연결 확인 (M1)

- 처음에는 `.env.local`의 `SUPABASE_URL`이 예시값(`xxxxxxxx`) 그대로였다. 사용자가 프로젝트 URL로 고쳤다.
  - 처음 받은 주소는 조직(Organization) 페이지 주소라서 쓸 수 없었다.
- 확인 결과:

| 항목 | 결과 |
|---|---|
| 테이블 4개, 뷰 `kev_dashboard_v` | 읽기 키와 secret 키 모두 조회 성공 |
| `sync_runs` 추가 컬럼 3개 | 있음 |
| RLS: 읽기 키로 `sync_runs` insert 시도 | 차단 (`42501`) |

- `CRON_SECRET`은 `openssl rand -hex 32`로 만들어 `.env.local`에 넣었다. Vercel에도 같은 값을 등록한다.

### 6.3 최초 백필 (M2)과 WAF 차단 수정

- 첫 실행은 `cve_enrichment 저장 실패`로 중단됐다 (`sync_runs` id 2, `error`).
  - 응답이 Cloudflare 차단 페이지였다. Supabase 앞단 WAF가 요청 본문을 공격으로 판단한 것이다.
  - 한 건씩 저장해 보니 CVE-2025-24893(XWiki) 하나만 막혔다. CVE 원문 설명 끝에 공격 재현 코드가 들어 있었다.
- 수정 (`lib/sync.ts`):
  - 200건 묶음 저장이 실패하면 한 건씩 저장한다.
  - 그래도 막히는 항목은 `description`만 비우고, `error`에 "원문 설명 저장 차단(WAF)"을 남긴다.
  - KEV 원문과 CVSS 정보는 정상으로 저장된다.
- 진단용 임시 스크립트는 지웠다. 진단 중 정상 저장된 104건은 유지했고, XWiki 항목은 지운 뒤 새 코드로 다시 저장했다.
- 재실행 결과 (`sync_runs` id 3, `ok`):

| 항목 | 결과 |
|---|---|
| KEV 저장 | 1,745건 (카탈로그 2026.10.14) |
| CVE 보강 (최근 365일) | 305건 모두 `ok`, CVSS 점수 305건 모두 있음 |
| 한국어 요약 | 0건 (`ANTHROPIC_API_KEY` 없음: 요약 생략) |

### 6.4 로컬 화면 확인

`next dev`로 띄워 서버 렌더 결과를 확인했다.

| 화면 | 결과 |
|---|---|
| 기본 (30일, 서버 OS·가상화) | 전체 신규 35건 중 4건, 원격 공격 가능 2건, CVSS 9.0 이상 1건 |
| 365일, 전체 | 305건, 원격 공격 가능 255건, CVSS 9.0 이상 137건, 랜섬웨어 악용 30건 |
| 90일, 네트워크 | 29건, 목록 29행 |

- 응답 시간: 첫 요청 2.5초(개발 서버 첫 컴파일 포함), 이후 0.3~0.8초. 운영 환경 기준 N-05(2초 이내)는 배포 후 다시 확인한다.
- '조치기한 경과'는 서버 HTML에서 '—'로 나온다. 오늘 날짜를 브라우저에서 계산하도록 만든 의도된 동작이다.

### 6.5 문서

- `todo.md`: Vercel 배포 절차를 할 일 목록으로 정리했다. 임시 사본이던 `todo.txt`는 지웠다.
- `PRD.md` v1.1: 미분류 비율 현행화(F-AREA-03), 일정 진행 상태(9장), WAF 차단 리스크(11장), 수정 이력을 반영했다.

### 6.6 Vercel 배포 확인 (M3)

- 운영 주소: https://vulnerabilty-z4ua.vercel.app/
- 사용자가 GitHub 저장소를 Import하고 환경변수 7개를 등록해 배포했다. `ANTHROPIC_API_KEY`는 아직 넣지 않았다.

| 확인 항목 | 결과 |
|---|---|
| 기본 화면 (30일, 서버 OS·가상화) | 정상. 신규 35건 중 4건, 목록 4행 |
| 365일, 전체 | 정상. 305건, 목록 305행 |
| 응답 시간 (N-05) | 첫 요청 2.85초(콜드 스타트 포함), 이후 1.3초, 365일 전체 1.7초 |
| 보안 헤더 (N-03) | `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy` 적용 |
| `/api/sync` 토큰 없음 / 틀린 토큰 (F-SYNC-04) | 둘 다 `401` |
| `/api/sync` 실제 토큰으로 수동 실행 (F-SYNC-10) | `200`, `ok`, 5.2초 (`sync_runs` id 4). 신규·변경 0건, 보강 대기 0건 |

- 수동 실행이 통과했으므로 Vercel의 `CRON_SECRET`이 로컬 값과 같다는 것도 확인됐다.
- Cron 등록 화면은 로그인이 필요해 확인하지 못했다. 첫 자동 실행은 2026-10-17 08:00 KST 예정이다.

### 6.7 Node.js 22 설치

- `brew install node`는 실패했다. 이 Mac은 macOS 12.7.6(Intel)인데, Homebrew가 이 버전용 미리 빌드된 패키지를 더 이상 제공하지 않는다(Tier 3). 그래서 의존 라이브러리 `simdutf`를 소스에서 빌드하다가 실패했다.
- 대신 nodejs.org 공식 설치 파일 `node-v22.20.0.pkg`로 설치했다. 기존 v6.10.3도 같은 공식 설치 파일(`org.nodejs.node.pkg`)로 깔려 있었기 때문에 `/usr/local/bin/node`가 그대로 교체됐다.
- 확인: `node -v` v22.20.0, `npm -v` 10.9.3, 프로젝트 폴더에서 `npm run typecheck` 통과.
- 처음 `npm run typecheck`가 `ENOENT package.json`으로 실패한 것은 홈 폴더에서 실행했기 때문이다. 프로젝트 폴더에서 실행하면 된다.
- Node 24 이상은 macOS 13.5 이상이 필요하므로 이 Mac에서는 22.x LTS를 유지한다.

## 7. 2026-10-19 작업

### 7.1 Vercel Cron 자동 실행 확인 (F-SYNC-03, M3)

Supabase `sync_runs`를 읽기 키로 조회해 확인했다.

| id | trigger | 시작 (KST) | 소요 | 상태 | 카탈로그 | 처리 |
|---|---|---|---|---|---|---|
| 5 | cron | 10/16 08:03:36 | 5초 | ok | 2026.10.15 | 신규 1, 보강 1 |
| 6 | cron | 10/17 08:03:36 | 5초 | ok | 2026.10.16 | 신규 2, 보강 2 |
| 7 | cron | 10/18 08:03:36 | 4초 | ok | 2026.10.16 | 변경 없음 |
| 8 | cron | 10/19 08:03:36 | 3초 | ok | 2026.10.16 | 변경 없음 |

- 첫 자동 실행은 예상한 10/17보다 하루 이른 10/16 08:03이었다. 배포 직후 등록된 Cron이 바로 그날 아침부터 실행됐다.
- 4회 모두 Hobby 플랜 허용 범위(08:00~08:59) 안에서 실행됐다. 수집 출처는 모두 cisa.gov였고, 미러 전환, 보강 오류, 대기 건은 없었다.
- 확인 시점의 CISA 원본도 2026.10.16(1,748건)이어서 최신 상태가 반영돼 있다. 10/18~19에 신규가 없는 것은 주말에 CISA 업데이트가 없었기 때문이다.
- KEV 등재 후 24시간 이내 반영(G1, 성공 지표 "반영 지연")을 충족한다. 2026.10.16 카탈로그는 10/16 17:15 UTC(10/17 02:15 KST)에 공개됐고, 약 6시간 뒤인 10/17 08:03 KST(id 6)에 반영됐다.
- Vercel의 Settings → Cron Jobs 화면은 직접 보지 않았다. 다만 `trigger = cron` 실행이 매일 기록되고 있어 등록이 된 것으로 판단했다.
- 모든 실행에 `ANTHROPIC_API_KEY 없음: 요약 생략`이 기록됐다. 한국어 요약은 키를 넣기 전까지 생성되지 않는다.
- 이력의 id 2 `error`(10/16 00:09)는 최초 백필 때 WAF에 막힌 건이다. 6.3에서 수정했고, 바로 다음 실행인 id 3부터 정상이다.

### 7.2 한국어 요약 시도와 크레딧 대기 (F-SUM-01)

`.env.local`에 `ANTHROPIC_API_KEY`를 넣고 `npm run backfill`을 실행했다.

| 순서 | 결과 | 원인과 조치 |
|---|---|---|
| 1. 첫 백필 | 요약 0건, 실패 60건, 대기 171건 | API 400: 워크스페이스에 속하지 않은 키라 `anthropic-workspace-id` 헤더가 필요했다. 키를 워크스페이스 키로 교체했다. 코드도 `ANTHROPIC_WORKSPACE_ID`를 받도록 고쳤다. |
| 2. 새 키로 시험 호출 1건 | 실패 | API 400: `Your credit balance is too low`. 인증은 통과했다. API 크레딧(Claude 구독과 별도)이 없다. |

- 처음 `npm run backfill`이 `ENOENT package.json`으로 실패한 것은 상위 폴더 `a/`에서 실행했기 때문이다. 프로젝트 폴더에서 실행하면 된다.
- 요약 실패는 건별로 격리되어 KEV 저장과 CVE 보강에는 영향이 없었다 (F-SUM-05). 보강 대기는 0건이다.

**코드 수정** (`lib/summarize.ts`, `.env.example`)

- `ANTHROPIC_WORKSPACE_ID` 환경변수(선택)를 추가했다. 값이 있으면 `anthropic-workspace-id` 헤더를 보내고, 비어 있으면 기존과 같다.
- `max_tokens`를 1500에서 4000으로 올리고 `output_config.effort`를 `low`로 지정했다. Sonnet 5.5는 답하기 전에 생각에도 토큰을 쓰므로, 기존 한도에서는 JSON이 잘릴 수 있었다. 짧은 요약이라 effort를 낮춰도 되고 비용도 줄어든다.
- 응답이 `max_tokens`에서 잘리거나 `refusal`로 거절되면 그 이유를 실패 메시지에 남긴다.
- 타입 검사는 통과했다. 실제 요약 생성은 크레딧이 없어 확인하지 못했다.

**충전 전까지의 운영**

- 충전은 당분간 하지 않기로 했다. 그동안 `.env.local`의 `ANTHROPIC_API_KEY`는 주석 처리해 둔다. 키가 있으면 로컬에서 실행할 때마다 요약을 시도했다가 실패한다. 키가 없으면 "ANTHROPIC_API_KEY 없음: 요약 생략"으로 건너뛴다.
- Vercel에도 충전 전까지 키를 넣지 않는다. 그동안 매일 Cron은 KEV 저장과 CVE 보강만 하고, 화면은 영문 원문과 "요약 대기 중"으로 표시한다 (F-SUM-06).
- 예상 비용(추정): 최초 백필 171건에 1~2달러, 이후 매일 신규 0~10건에 월 1달러 미만이다. 최소 충전 금액(5달러)이면 충분하다.

### 7.3 중복 Vercel 프로젝트 정리

- `b888968` push 후 GitHub 커밋 상태에서 같은 저장소에 Vercel 프로젝트 3개가 연결된 것을 확인했다. 저장소를 여러 번 Import하면서 생긴 것으로 보인다.

| 프로젝트 | 배포 | 응답 | 조치 |
|---|---|---|---|
| `vulnerabilty-z4ua` | 성공 | `200` | 운영 프로젝트. 유지 |
| `vulnerabilty-foud` | 성공 | `500` (환경변수 미등록으로 추정) | 삭제 |
| `vulnerabilty` | 10/16부터 매번 빌드 실패 | — | 삭제 |

- `vulnerabilty`의 실패 때문에 GitHub 커밋에 failure(✗)가 표시되고 있었다.
- 두 중복 프로젝트에도 `vercel.json`의 Cron이 등록되지만 `CRON_SECRET`이 없어 `401`로 거절됐다. 데이터에는 영향이 없었다.
- 사용자가 Vercel 대시보드에서 두 프로젝트를 삭제했다. 이 Mac에는 Vercel 로그인 정보가 없어 직접 삭제하지 못했다.
- 삭제 후 확인 결과:
  - `vulnerabilty-foud.vercel.app`: `404 DEPLOYMENT_NOT_FOUND`
  - 운영 `vulnerabilty-z4ua.vercel.app`: `200`, 카탈로그 2026.10.16 표시
  - 운영 `/api/sync`: 토큰 없이 호출하면 `401`
- `vulnerabilty`는 배포된 주소가 없어 접속으로는 확인할 수 없다. 다음 push의 GitHub 커밋 상태에 Vercel 항목이 운영 하나만 남으면 정리가 끝난 것이다.
- 확인 완료: 다음 push(`501167a`)의 GitHub 커밋 상태는 `success`였다. Vercel 항목은 운영 `vulnerabilty-z4ua` 하나뿐이었다. 두 중복 프로젝트가 모두 정리됐다.

## 8. 2026-12-18 작업: v2 (KEV + KISA 병합)

### 8.1 결정

- 모바일 Claude와 논의한 "KISA CVE 정보 병합"을 v2로 진행하기로 했다. 범위는 KEV 항목에 KISA 공지를 표시하는 것(1단계)과 KISA에만 있는 항목까지 보여 주는 것(2단계)이다.
- v1과 v2를 따로 호출·관리하기 위해 한 앱 안에서 경로를 나누는 방식을 골랐다. v1은 `/`·`/api/sync`, v2는 `/v2`·`/api/v2/sync`를 쓴다. 같은 Supabase를 쓰되 v2 테이블만 추가했다. 요구사항은 `PRD-v2.md`에 정리했다.
- v1은 `v1.0.0` 태그로 고정했고, 개발은 `v2` 브랜치에서 했다.

### 8.2 KISA 데이터 확인

| 항목 | 결과 |
|---|---|
| 공식 RSS `knvd.krcert.or.kr/rss/security/notice` | 정상. 최근 10건(약 3일치)만 제공 |
| 포털 내부 목록 API `POST /api/core/pu/view/vuln-notice/get` | 공지 본문 전체를 주고 페이지 이동이 된다. 전체 3,218건. 공식 문서는 없다. |
| 목록 API 속도 | 5건 14초, 10건 33초, 20건 70초. 공지 1건에 약 3초 |
| 공지일 | 목록 API에는 날짜 필드가 없다. 공지 ID(ObjectId) 앞 8자리가 등록 시각이고 RSS `pubDate`와 일치했다. |
| RSS와 목록 API 본문 | 같은 공지 4건의 해시(공백 정규화)가 모두 같았다. |
| RSS 10건과 KEV 대조 | CVE 35개 중 KEV에 있는 것은 5개 |

### 8.3 구현

| 파일 | 내용 |
|---|---|
| `supabase/migrations/002_v2_kisa.sql` | `kisa_notices`, `kisa_notice_cves`, `kisa_cve_enrichment`, `kisa_sync_runs`, 뷰 `kisa_notice_cve_v`, `kisa_notice_stats_v`. RLS는 v1과 같다. |
| `lib/v2/kisa.ts` | 수집·파싱. 매일은 RSS 먼저, 저장된 최신 공지와 RSS 사이에 빈 구간이 있을 때만 목록 API(10건/페이지). CVE·벤더·제품명 추출, CISA 재공유 판별 |
| `lib/v2/areas-kr.ts` | 국내 제품 영역 규칙. 안 맞으면 v1 규칙으로 넘긴다. `lib/areas.ts`는 고치지 않았다. |
| `lib/v2/sync.ts` | 신규·변경 공지 저장, 공지-CVE 연결, KEV에 없는 CVE 보강, WAF 대비 한 건씩 재시도, `kisa_sync_runs` 기록 |
| `lib/v2/merge.ts` | KEV 행(CVE 단위)과 KISA 행(공지 단위) 병합, 우선순위(최우선/높음/보통) |
| `app/v2/page.tsx`, `components/v2/DashboardV2.tsx`, `app/v2/v2.css` | v2 화면 |
| `app/api/v2/sync/route.ts` | v2 동기화 API. v1과 같은 `CRON_SECRET` 인증 |
| `app/api/v2/notice/route.ts` | 공지 본문과 CVE 상세를 공지를 열 때만 받는 API (인증 없음, 공개 정보) |
| `scripts/v2-backfill.ts`, `scripts/v2-check.ts` | `npm run v2:backfill`, `npm run v2:check` |
| `vercel.json` | Cron `/api/v2/sync` `30 23 * * *` 추가 |

설계 중 바꾼 점:

- 목록 API가 느려서 매일 수집을 RSS 우선으로 바꿨다. 처음에는 목록 API를 1차로 쓰려 했다.
- 공지 하나에 CVE가 많게는 1,417개(MS 10월 정기 공지)여서 KISA 행을 CVE 단위가 아니라 공지 단위로 뒀다.
- 365일치 본문이 합계 160만 자여서, 목록에는 공지별 집계(뷰)만 보내고 본문과 CVE 목록은 `/api/v2/notice`로 필요할 때 받게 했다.
- 목록은 우선순위 → 최신 날짜 → CVSS 순으로 정렬한다.
- 백필 중에 보강 "대기" 건수가 회당 상한으로 잘린 뒤에 세어져 0으로 나오는 버그를 찾아 고쳤다.

### 8.4 백필 결과 (Supabase)

| 항목 | 값 |
|---|---|
| 공지 (최근 365일, 2025-12-18 이후) | 487건 (목록 API 49페이지) |
| CVE 없는 공지 | 19건 |
| CISA 재공유 공지 | 150건 |
| 공지에 나온 CVE (중복 제외) | 8,817개. 그중 KEV에 있는 것 383개 |
| KEV에 없는 CVE 보강 (최근 180일 공지) | 7,142건: ok 7,095, not_found 9, error 38 (6시간 뒤 자동 재시도) |
| WAF 차단 | 0건 |

영역 분포: 웹·업무 애플리케이션 264(CISA 재공유 150건 포함), 미들웨어 78, 서버 OS 51, 네트워크 50, 보안 솔루션 21, 단말 10, 백업 8, 운영 도구 5. 재공유를 빼도 웹·업무 애플리케이션(미분류)이 약 3분의 1이라 국내 제품 규칙을 더 보완할 여지가 있다.

### 8.5 검증

| 항목 | 결과 |
|---|---|
| 타입 검사, 프로덕션 빌드 | 통과 |
| `npm run v2:check` | 목록 API 5건, RSS 10건 파싱 정상. 벤더·제품·영역·CISA 재공유 표시 확인 |
| 병합 로직 (합성 데이터) | CISA 재공유는 최우선에서 빠짐, CVE가 모두 KEV에 있는 공지는 KISA 행을 만들지 않음, 기간 밖 KEV 항목이 기간 안 KISA 공지로 올라옴 |
| 로컬 `/v2` (30일) | `200`, 0.35~0.54초. 최우선 27, 높음 47, 보통 45 |
| 로컬 `/v2?days=365` | `200`, 0.97초, 1.6MB |
| 로컬 `/` (v1) | `200`. 변화 없음 |
| `/api/v2/notice` | 정상 `200` 0.13초, 잘못된 ID `400` |
| `/api/v2/sync` | 토큰 없이 `401`. 토큰으로 수동 실행 `200`, RSS만으로 1.4초, `ok` (`kisa_sync_runs` id 9) |
| 빈 구간 채우기 | 최신 공지를 6일 전으로 가정하자 RSS 10건 + 목록 API 2페이지로 채움 (`rss+api`) |

- 화면은 HTML 응답으로만 확인했다. 브라우저에서 직접 보지는 않았다.
- Vercel 미리보기 배포(`v2` 브랜치, ee60cf1)에서 `/v2`가 `200`, 로컬과 같은 수치(최우선 27, KISA만 45)로 표시됐다. 운영 반영(`main` 병합)은 사용자 결정을 기다린다(메일로 문의).

### 8.6 운영 반영 (2026-12-19)

사용자 승인을 받아 `v2`를 `main`에 fast-forward로 병합하고 push했다(`814b19d`). Vercel 운영 배포 `dpl_9s4V2Nt8M5tx1xPyLmDYDzmhAwxc`는 READY 상태다.

| 운영 주소 | 결과 |
|---|---|
| `/v2` | `200`. 로컬과 같은 수치(최우선 27, KISA만 45) |
| `/` (v1) | `200`, 1.7초 |
| `/api/v2/notice` | `200` |
| `/api/v2/sync`, `/api/sync` | 토큰 없이 `401` |

- `/v2` 응답이 2.7~3.5초로 v1 목표(2초)보다 느리다. 로컬에서는 0.5초였다.
- 운영 함수 리전이 `iad1`(미국 동부)이고 Supabase는 `ap-northeast-2`(서울)이다. v2는 DB를 세 단계로 나눠 조회하므로 왕복 지연이 쌓인다.
- Next.js의 `preferredRegion`은 이 버전에서 deprecated라 쓰지 않았다. 함수 리전을 `icn1`(서울)로 옮기면 나아질 것으로 보지만, v1에도 함께 적용되는 설정이라 사용자 결정을 기다린다.

### 8.7 함수 리전을 서울로 이전 (2026-12-19)

사용자 승인을 받아 `vercel.json`에 `"regions": ["icn1"]`를 넣었다(`794cb8a`). 프로젝트 전체 설정이라 v1에도 적용된다. 응답 헤더 `x-vercel-id: icn1::icn1::…`로 서울 실행을 확인했다.

| 운영 주소 | 이전 (`iad1`) | 이후 (`icn1`) |
|---|---|---|
| `/v2` | 2.7~3.5초 | 0.9~1.3초 |
| `/` (v1) | 1.7초 | 0.4~0.5초 |
| `/api/v2/notice` | 1.6초 | 0.5초 |

- 운영에서 수동 동기화도 확인했다. `/api/v2/sync`는 `200`, 1.8초, `ok`(`kisa_sync_runs` id 10). `/api/sync`는 `200`, 2.0초, `ok`(`sync_runs` id 71, 카탈로그 2026.12.17, 보강 19건).
- 되돌리려면 `vercel.json`에서 `regions` 줄을 지우면 된다.
