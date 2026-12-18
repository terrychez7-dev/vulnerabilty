// v2 최초 구축용: 로컬에서 KISA 공지를 KISA_BACKFILL_DAYS(기본 365일)만큼 받고, KEV에 없는 CVE 보강을 끝까지 채웁니다.
// 실행: npm run v2:backfill   (.env.local 필요, v1 백필로 kev_vulns가 채워져 있어야 합니다)
import { runKisaSync } from "../lib/v2/sync";

async function main() {
  const days = Number(process.env.KISA_BACKFILL_DAYS) || 365;
  const skipNotices = process.env.KISA_BACKFILL_SKIP_NOTICES === "1"; // 공지는 이미 받았고 보강만 이어갈 때
  for (let round = 1; round <= 30; round++) {
    const r = await runKisaSync({
      trigger: "backfill",
      budgetMs: round === 1 ? 4 * 3_600_000 : 15 * 60_000,
      sinceDays: days,
      preferRss: false,
      maxPages: round === 1 && !skipNotices ? 300 : 0, // 공지는 첫 회에 모두 받고(10건/페이지, 페이지당 약 30초), 이후에는 보강만 이어갑니다.
      enrichLimit: 1000,
      log: (m) => console.log(`[${round}] ${m}`),
    });
    console.log(`[${round}] 남은 보강 ${r.pendingEnrich}건`);
    if (r.pendingEnrich === 0 || r.enriched === 0) break;
  }
  console.log("완료");
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
