// v2 전용: KISA 공지 영역 분류 규칙. KISA 공지에만 적용합니다.
// 순서: 국내 제품 규칙(KR_RULES) → v1 규칙(lib/areas.ts) → v1이 미분류(app)로 둔 것만 보완 규칙(EXTRA_RULES).
// v1 분류에 영향을 주지 않도록 lib/areas.ts는 고치지 않습니다.
// 규칙을 바꾸면 저장된 공지에도 반영해야 합니다: npm run v2:reclassify (기본은 미리보기, --apply로 저장)
import { classify, type AreaKey } from "../areas";

const KR_RULES: { key: AreaKey; pattern: RegExp }[] = [
  { key: "network", pattern: /시큐아이|secui|윈스|\bwins\b|파이오링크|piolink|다산네트웍스|유비쿼스|ubiquoss|아이피타임|iptime|넥스지|nexg|엑스게이트|axgate/ },
  {
    key: "security",
    pattern:
      /안랩|ahnlab|이스트시큐리티|알약|지란지교|이글루|igloo|파수|fasoo|소프트캠프|softcamp|펜타시큐리티|penta ?security|이니텍|initech|드림시큐리티|라온시큐어|raonsecure|케이사인|ksign|잉카인터넷|nprotect|넷앤드|한싹|휴네시온|피앤피시큐어|지니언스|genians|시큐브|secuve|사이버이메지네이션|d-bridge/,
  },
  { key: "mgmt", pattern: /에스티이지|e-gene|\bitsm\b/ },
  {
    key: "middleware",
    pattern: /티맥스|tmax|jeus|webtob|tibero|큐브리드|cubrid|전자정부|egovframe|알티베이스|altibase|포시에스|oz report|ozserver|엠투소프트|ers (?:dataserver|reportingserver)/,
  },
  {
    key: "endpoint",
    pattern:
      /한컴|한글과컴퓨터|hancom|\bhwp\b|한글 ?(?:워드|뷰어)|알툴즈|알집|반디집|bandizip|카카오톡|kakaotalk|웨일|whale|공동인증서|인증서 ?프로그램|보안인증 소프트웨어|전자금융 소프트웨어|anysign|trustpki|wgear|softmanager/,
  },
];

// v1 규칙에 없지만 KISA 공지에 자주 나오는 제품. v1이 미분류로 둔 공지에만 적용하므로 v1이 맞힌 분류는 바뀌지 않습니다.
const EXTRA_RULES: { key: AreaKey; pattern: RegExp }[] = [
  // "MS 12월 보안 위협에 따른 정기 보안 업데이트 권고": 벤더가 제목 앞에 없어 v1 규칙에 걸리지 않습니다.
  { key: "server_os", pattern: /^ms \d{1,2}월|microsoft|ntlm|samba|packagekit|inetutils|docker engine|portainer/ },
  {
    key: "network",
    pattern: /unified cm|expressway|emergency responder|networking central|ruckus|zonedirector|smartzone|lantronix|unity connection|crosswork|network services orchestrator/,
  },
  { key: "security", pattern: /forticlientems|splunk|modsecurity|trivy|secure workload|email security appliance/ },
  { key: "mgmt", pattern: /cpanel|\bwhm\b|termix|integrated lights-out|\bilo \d|oneview/ },
  {
    key: "middleware",
    pattern: /openssl|wolfssl|\bcurl\b|libcurl|node\.js|next\.js|\bvite\b|django|laravel|h2 database|mongodb|\bmq\b|\bdb2\b|react 서버 컴포넌트|react-server-dom/,
  },
  { key: "endpoint", pattern: /notepad\+\+|7-zip|\bzoom\b|redmi|airoha|칩셋|\bvvx\b|\btrio \d|plex media/ },
];

export function classifyKisa(vendor: string | null, products: string[], title: string): AreaKey {
  const text = `${vendor ?? ""} ${products.join(" ")} ${title}`.toLowerCase();
  for (const r of KR_RULES) if (r.pattern.test(text)) return r.key;
  // 제목의 "제품 보안 업데이트 권고" 같은 공통 문구는 v1 규칙에 걸리지 않으므로 그대로 넘겨도 됩니다.
  const v1 = classify(vendor ?? "", products.join(" "), title);
  if (v1 !== "app") return v1;
  // MS 정기 업데이트처럼 제목이 "MS"로 시작하는 경우를 위해 제목만 따로도 검사합니다.
  const titleText = title.toLowerCase();
  for (const r of EXTRA_RULES) if (r.pattern.test(text) || r.pattern.test(titleText)) return r.key;
  return "app";
}
