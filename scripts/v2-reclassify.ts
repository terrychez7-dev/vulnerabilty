// lib/v2/areas-kr.ts 규칙을 바꾼 뒤, 이미 저장된 KISA 공지의 영역(area)을 새 규칙으로 다시 계산합니다.
// 실행: npm run v2:reclassify            (미리보기: 바뀔 공지만 출력, 저장하지 않음)
//       npm run v2:reclassify -- --apply (kisa_notices.area에 저장)
// 되돌리려면 규칙 파일을 이전 버전으로 돌리고 --apply로 다시 실행하면 됩니다.
import { AREA_NAME } from "../lib/areas";
import { adminClient, readClient } from "../lib/supabase";
import { classifyKisa } from "../lib/v2/areas-kr";

type Row = { notice_id: string; title: string; vendor: string | null; products: string[]; area: string };

async function main() {
  const apply = process.argv.includes("--apply");
  // 미리보기는 읽기 키만 있으면 됩니다. 저장할 때만 secret 키를 씁니다.
  const db = apply ? adminClient() : readClient();
  const rows: Row[] = [];
  for (let from = 0; ; from += 1000) {
    const { data, error } = await db
      .from("kisa_notices")
      .select("notice_id,title,vendor,products,area")
      .order("notice_id")
      .range(from, from + 999);
    if (error) throw new Error(`kisa_notices 조회 실패: ${error.message}`);
    rows.push(...((data ?? []) as Row[]));
    if (!data || data.length < 1000) break;
  }

  const before: Record<string, number> = {};
  const after: Record<string, number> = {};
  const changes: (Row & { next: string })[] = [];
  for (const r of rows) {
    const next = classifyKisa(r.vendor, r.products ?? [], r.title);
    before[r.area] = (before[r.area] ?? 0) + 1;
    after[next] = (after[next] ?? 0) + 1;
    if (next !== r.area) changes.push({ ...r, next });
  }

  for (const c of changes) {
    console.log(`${AREA_NAME[c.area] ?? c.area} → ${AREA_NAME[c.next] ?? c.next} | ${c.vendor ?? "-"} | ${c.title} | ${(c.products ?? []).join(", ")}`);
  }
  console.log(`\n공지 ${rows.length}건 중 ${changes.length}건이 바뀝니다.`);
  for (const k of Object.keys(AREA_NAME)) {
    console.log(`  ${AREA_NAME[k]}: ${before[k] ?? 0} → ${after[k] ?? 0}`);
  }

  if (!apply) {
    console.log("\n미리보기입니다. 저장하려면 --apply를 붙여 실행하세요.");
    return;
  }
  for (const c of changes) {
    const { error } = await db.from("kisa_notices").update({ area: c.next }).eq("notice_id", c.notice_id);
    if (error) throw new Error(`${c.notice_id} 저장 실패: ${error.message}`);
  }
  console.log(`\n${changes.length}건 저장 완료`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
