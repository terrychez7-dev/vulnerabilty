@AGENTS.md

# KEV 인프라 취약점 대시보드

CISA KEV(실제 악용 확인 취약점)를 수집해 인프라 영역별로 보여 주는 대시보드다. Next.js(Vercel) + Supabase + Claude API로 구성된다.

## 작업을 시작할 때 읽을 문서

- `PRD.md`: 요구사항 기준 문서. 요구사항 ID(F-SYNC, F-AREA, F-SUM, F-UI, N-)로 작업을 대조한다.
- `WORKLOG.md`: 지금까지 한 일과 결정, 검증 결과. 맨 아래 장이 가장 최근 작업이다.
- `todo.md`: 남은 할 일 체크리스트.
- `PRD-v2.md`: v2(KEV + KISA 병합) 요구사항. ID는 V2-SYNC, V2-MRG, V2-UI.

새 작업이 끝나면 `WORKLOG.md`에 날짜별 장을 추가하고, 완료된 항목은 `todo.md`에서 체크한다. 요구사항이나 상태 같은 사실이 바뀌었을 때만 `PRD.md`를 고친다.

## v1 / v2

- v1(KEV만)은 `v1.0.0` 태그로 고정돼 있다. 화면 `/`, 동기화 `/api/sync`, 이력 `sync_runs`.
- v2(KEV + KISA)는 화면 `/v2`, 동기화 `/api/v2/sync`, 이력 `kisa_sync_runs`. 개발은 `v2` 브랜치에서 하고 `main`에 병합한다.
- v2 코드는 `lib/v2/`, `components/v2/`, `app/v2/`에 둔다. v1 파일(`lib/*.ts`, `components/Dashboard.tsx`, v1 테이블·뷰)은 v2 작업 때문에 고치지 않는다.
- v2는 v1 테이블을 읽기만 한다. KEV 데이터는 v1 동기화가 채운다.

## 운영 정보

- 운영 주소: https://vulnerabilty-z4ua.vercel.app/
- GitHub: https://github.com/terrychez7-dev/vulnerabilty (`main`에 push하면 Vercel이 자동 배포)
- Vercel 함수 리전: `vercel.json`의 `regions`로 서울(`icn1`)에 고정했다. Supabase(서울)와 같은 지역이다.
- Vercel Cron: `vercel.json`의 `0 23 * * *`(UTC) = 매일 08:00 KST(v1), `30 23 * * *`(v2). Hobby 플랜이라 둘 다 08:00~08:59 KST 사이에 실행된다. 대시보드에서는 편집할 수 없고 `vercel.json`으로만 바꾼다.
- 동기화 이력은 Supabase `sync_runs`(v1), `kisa_sync_runs`(v2) 테이블에 있다. `trigger` 값은 `cron` / `manual` / `backfill`이다.

## 주요 파일

- `lib/sync.ts`: 동기화 흐름 (KEV 저장 → CVE 보강 → 한국어 요약)
- `lib/areas.ts`: 영역 분류 규칙. 점검은 `npm run area-report`로 한다.
- `lib/summarize.ts`: Claude 요약 프롬프트
- `components/Dashboard.tsx`: 화면
- `supabase/migrations/001_kev_schema.sql`: 스키마와 RLS
- `lib/v2/kisa.ts`: KISA 공지 수집·파싱 (RSS 먼저, 빈 구간만 목록 API). 점검은 `npm run v2:check`
- `lib/v2/areas-kr.ts`: KISA 공지 영역 분류 (국내 제품 → v1 규칙 → 미분류 보완). 규칙을 바꾸면 `npm run v2:reclassify`(미리보기) → `-- --apply`(저장)
- `lib/v2/sync.ts`, `lib/v2/merge.ts`: v2 동기화, KEV·KISA 병합과 우선순위
- `supabase/migrations/002_v2_kisa.sql`: v2 테이블(`kisa_*`)

## 로컬 환경 주의

작업은 Mac과 Windows PC 두 곳에서 번갈아 한다. 어느 PC인지 먼저 확인하고 그 환경에 맞는 명령을 쓴다.

### 두 PC 공통

- 두 PC는 GitHub 저장소로 동기화한다. 작업 시작 전에 `git pull`, 끝나면 `WORKLOG.md`·`todo.md`를 정리한 뒤 commit·push한다.
- Node는 두 PC 모두 22.x로 맞춘다.
- `node_modules`, `.next`는 운영체제별 파일이라 공유하지 않는다. PC를 옮기거나 `package-lock.json`이 바뀌면 그 PC에서 `npm ci`를 다시 실행한다.
- `.env.local`은 Git에 올리지 않으므로 PC마다 따로 둔다. 비밀값이 바뀌면 두 PC 모두 고친다.
- 줄바꿈은 `.gitattributes`로 LF로 통일한다.
- 비밀값(Supabase secret 키, `CRON_SECRET`, `ANTHROPIC_API_KEY`)은 `.env.local`에만 둔다. 출력할 때는 앞 몇 글자만 보이게 가리고, 커밋하지 않는다.
- Supabase 앞단 WAF가 공격 코드가 든 CVE 원문을 막을 수 있다. `lib/sync.ts`에서 한 건씩 재시도하는 방식으로 처리한다 (`WORKLOG.md` 6.3).
- `next dev`를 실행하면 `AGENTS.md`의 Next.js 안내 블록이 다시 생성된다. 지우지 말고 그대로 둔다.

### Mac

- macOS 12(Intel)이고, 시스템 Node는 공식 설치 파일로 깐 v22.20.0이다 (`/usr/local/bin/node`). `npm` 명령은 프로젝트 폴더에서 바로 실행하면 된다.
- Homebrew는 macOS 12용 패키지를 더 이상 제공하지 않아 `brew install node`가 소스 빌드 중 실패한다. Node를 올릴 때는 nodejs.org의 22.x `.pkg`를 쓴다 (Node 24 이상은 macOS 13.5 이상 필요).

### Windows

- 프로젝트 경로는 `D:\Claude\a\kev-dashboard-vercel`이다. 명령은 PowerShell 기준으로 안내한다.
- Node는 nodejs.org의 22.x LTS `.msi`로 설치한다.
- 이 저장소에서는 `git config core.fileMode false`, `git config core.autocrlf input`을 설정해 둔다.
- 셸 명령이 Mac과 다르다. 예: `rm -rf` 대신 `Remove-Item -Recurse -Force`, `cp` 대신 `Copy-Item`. README의 `openssl` 명령이 없으면 다른 방법으로 긴 임의 문자열을 만든다.
