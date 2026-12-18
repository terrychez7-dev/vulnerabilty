// v2 전용: 국내 제품 영역 분류 규칙. KISA 공지에만 적용하고, 맞는 규칙이 없으면 v1 규칙(lib/areas.ts)으로 넘깁니다.
// v1 분류에 영향을 주지 않도록 lib/areas.ts는 고치지 않습니다.
import { classify, type AreaKey } from "../areas";

const KR_RULES: { key: AreaKey; pattern: RegExp }[] = [
  { key: "network", pattern: /시큐아이|secui|윈스|\bwins\b|파이오링크|piolink|다산네트웍스|유비쿼스|ubiquoss|아이피타임|iptime|넥스지|nexg|엑스게이트|axgate/ },
  {
    key: "security",
    pattern:
      /안랩|ahnlab|이스트시큐리티|알약|지란지교|이글루|igloo|파수|fasoo|소프트캠프|softcamp|펜타시큐리티|penta ?security|이니텍|initech|드림시큐리티|라온시큐어|raonsecure|케이사인|ksign|잉카인터넷|nprotect|넷앤드|한싹|휴네시온|피앤피시큐어|지니언스|genians/,
  },
  { key: "middleware", pattern: /티맥스|tmax|jeus|webtob|tibero|큐브리드|cubrid|전자정부|egovframe|알티베이스|altibase/ },
  { key: "endpoint", pattern: /한컴|한글과컴퓨터|hancom|\bhwp\b|한글 ?(?:워드|뷰어)|알툴즈|알집|반디집|bandizip|카카오톡|kakaotalk|웨일|whale|공동인증서|인증서 ?프로그램/ },
];

export function classifyKisa(vendor: string | null, products: string[], title: string): AreaKey {
  const text = `${vendor ?? ""} ${products.join(" ")} ${title}`.toLowerCase();
  for (const r of KR_RULES) if (r.pattern.test(text)) return r.key;
  // 제목의 "제품 보안 업데이트 권고" 같은 공통 문구는 v1 규칙에 걸리지 않으므로 그대로 넘겨도 됩니다.
  return classify(vendor ?? "", products.join(" "), title);
}
