// v2 수집 점검: DB 없이 KISA 목록 API와 RSS를 받아 파싱 결과를 보여 줍니다.
// 실행: npm run v2:check
import { fetchKisaPage, fetchKisaRss, isCisaRelay } from "../lib/v2/kisa";
import { AREA_NAME } from "../lib/areas";

async function main() {
  const [api, rss] = await Promise.allSettled([fetchKisaPage(0, 5), fetchKisaRss()]);
  for (const [name, r] of [["목록 API", api], ["RSS", rss]] as const) {
    if (r.status === "rejected") {
      console.log(`\n[${name}] 실패: ${(r.reason as Error).message}`);
      continue;
    }
    console.log(`\n[${name}] ${r.value.length}건`);
    for (const n of r.value) {
      console.log(
        `${n.published_at.slice(0, 16)} | ${AREA_NAME[n.area] ?? n.area} | ${n.vendor ?? "-"} | CVE ${n.cves.length} | ` +
          `${n.title}${isCisaRelay(n.title) ? " (CISA 재공유)" : ""}${n.products.length ? ` | 제품: ${n.products.slice(0, 3).join(", ")}` : ""}`,
      );
    }
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
