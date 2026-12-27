import {
  AnalysisReport,
  HpTransition,
  RiskLevel,
  StageId,
  StaticFinding,
  StaticScanResult,
} from '../types/security';

const SQL_KEYWORD_RE = /\b(SELECT|INSERT|UPDATE|DELETE|FROM|WHERE|UNION|ORDER\s+BY|GROUP\s+BY|LIKE|VALUES|SET)\b/i;

const PARAMETERIZED_PATTERNS: RegExp[] = [
  /\bPreparedStatement\b/i,
  /\bprepareStatement\s*\(/i,
  /\bset(?:String|Int|Long|Double|Boolean|Object)\s*\(/i,
  /\b(?:execute|query|prepare|all|get|run)\s*\([^,\n]+,\s*(?:\[|\(|params\b|values\b)/i,
  /=\s*\?(?!\?)/,
  /\bLIKE\s+\?/i,
  /\$\d+\b/,
  /:\w+/,
  /%\s*\w+\s*\)\s*$/m,
];

function nowStamp(): string {
  const d = new Date();
  return d.toTimeString().slice(0, 8);
}

function clamp(n: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, n));
}

function hasSqlContext(line: string, fullCode: string): boolean {
  return SQL_KEYWORD_RE.test(line) || SQL_KEYWORD_RE.test(fullCode);
}

/**
 * Stage 1: Deterministic regex-based static inspection.
 * Runs synchronously before AI/demo stage 2 analysis so users get instant log feedback.
 */
export function analyzeStaticCode(code: string): StaticScanResult {
  const started = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const normalized = code.replace(/\r\n/g, '\n');
  const lines = normalized.split('\n');
  const findings: StaticFinding[] = [];
  const timestamp = nowStamp();

  const isTrimmedEmpty = normalized.trim().length === 0;
  if (isTrimmedEmpty) {
    return {
      findings: [
        {
          id: 'empty-input',
          ruleId: 'QG-000',
          severity: 'LOW',
          line: 1,
          title: '검사할 코드가 비어 있습니다',
          snippet: '(empty)',
          detail: 'SQL 쿼리가 포함된 코드를 입력하거나 스테이지 예제를 불러온 뒤 다시 실행하세요.',
          timestamp,
        },
      ],
      staticRisk: 'WARNING',
      staticScore: 50,
      hasParameterizedQuery: false,
      scannedLines: 0,
      elapsedMs: 1,
    };
  }

  let sqlDetected = false;
  lines.forEach((rawLine, index) => {
    const lineNo = index + 1;
    const line = rawLine.trim();
    if (!line || line.startsWith('//') || line.startsWith('#') || line.startsWith('*')) {
      return;
    }

    if (SQL_KEYWORD_RE.test(line)) {
      sqlDetected = true;
    }

    // 1. String concatenation with '+' around SQL fragments
    const plusConcatRegex =
      /(["'`][^"'`]*(?:SELECT|INSERT|UPDATE|DELETE|WHERE|AND|OR|LIKE|FROM|ORDER\s+BY|VALUES|SET)[^"'`]*["'`]\s*\+|\+\s*["'`][^"'`]*(?:SELECT|INSERT|UPDATE|DELETE|WHERE|AND|OR|LIKE|FROM|ORDER\s+BY|VALUES|SET)?[^"'`]*["'`])/i;
    const trailingPlusSql =
      /(?:WHERE|AND|OR|LIKE|ORDER\s+BY|VALUES|SET)\s*[^"'`]*["']\s*\+\s*[a-zA-Z_$][\w.]*/i;
    const simpleConcatVar =
      /["']\s*\+\s*(?:req\.|user|pass|id|key|query|input|name|email|sort|search|\$|[a-zA-Z_][\w.]*)/i;

    if (
      hasSqlContext(line, normalized) &&
      (trailingPlusSql.test(line) || (plusConcatRegex.test(line) && simpleConcatVar.test(line)))
    ) {
      findings.push({
        id: `concat-${lineNo}`,
        ruleId: 'QG-101',
        severity: 'HIGH',
        line: lineNo,
        title: '문자열 결합(+)으로 변수 직접 연결 탐지',
        snippet: line.slice(0, 96),
        detail: 'SQL 구문과 사용자 입력값을 + 연산자로 연결하면 공격자가 따옴표와 연산자를 주입해 쿼리 구조를 변조할 수 있습니다.',
        timestamp,
      });
    }

    // 2. PHP dot concatenation inside SQL
    if (
      hasSqlContext(line, normalized) &&
      /["'][^"']*(?:WHERE|AND|OR|LIKE|VALUES|SET|=)[^"']*["']\s*\.\s*\$[a-zA-Z_]\w*/i.test(line)
    ) {
      findings.push({
        id: `php-concat-${lineNo}`,
        ruleId: 'QG-102',
        severity: 'HIGH',
        line: lineNo,
        title: 'PHP 문자열 결합(.) 변수 주입 위험',
        snippet: line.slice(0, 96),
        detail: 'PHP의 마침표(.) 연산자로 $_GET/$_POST 변수를 SQL에 붙이면 즉시 SQL 인젝션에 노출됩니다.',
        timestamp,
      });
    }

    // 3. JavaScript template literal interpolation INSIDE a SQL string (not as a bound parameter array item)
    const isBoundParamLine = /\.(?:execute|query|run|all|get)\s*\([^,]+,\s*\[.*`[^`]*\$\{/.test(line);
    if (
      hasSqlContext(line, normalized) &&
      !isBoundParamLine &&
      /`[^`]*\$\{[^}]+\}[^`]*`/.test(line)
    ) {
      findings.push({
        id: `tpl-${lineNo}`,
        ruleId: 'QG-103',
        severity: 'HIGH',
        line: lineNo,
        title: '템플릿 리터럴(${...}) 직접 삽입 탐지',
        snippet: line.slice(0, 96),
        detail: '백틱(`) 문자열 내부에 변수를 직접 보간하면 특수문자 이스케이프 없이 쿼리로 해석됩니다.',
        timestamp,
      });
    } else if (
      hasSqlContext(line, normalized) &&
      !isBoundParamLine &&
      /(?:WHERE|AND|OR|LIKE|VALUES|SET|ORDER\s+BY)\b.*\$\{[^}]+\}/i.test(line)
    ) {
      findings.push({
        id: `tpl-multi-${lineNo}`,
        ruleId: 'QG-103',
        severity: 'HIGH',
        line: lineNo,
        title: 'SQL 절 내부 템플릿 리터럴(${...}) 직접 삽입',
        snippet: line.slice(0, 96),
        detail: '멀티라인 SQL 템플릿 안에 사용자 입력 변수가 직접 삽입되어 있습니다.',
        timestamp,
      });
    }

    // 4. Python f-string / .format() / % formatting in SQL
    if (
      hasSqlContext(line, normalized) &&
      (/\bf"(?:\\.|[^"\\])*\{[^}]+\}(?:\\.|[^"\\])*"/i.test(line) ||
        /\bf'(?:\\.|[^'\\])*\{[^}]+\}(?:\\.|[^'\\])*'/i.test(line) ||
        /["'](?:[^"']|(?<=")'|(?<=')")*(?:SELECT|WHERE|INSERT|UPDATE|DELETE).*["']\s*\.\s*format\s*\(/i.test(line) ||
        /["'](?:SELECT|WHERE|INSERT|UPDATE|DELETE).*%s.*["']\s*%\s*[^,]/i.test(line))
    ) {
      findings.push({
        id: `pyfmt-${lineNo}`,
        ruleId: 'QG-104',
        severity: 'HIGH',
        line: lineNo,
        title: 'Python 문자열 포매팅(f-string/format/%) SQL 주입',
        snippet: line.slice(0, 96),
        detail: 'cursor.execute()의 두 번째 인자 튜플로 값을 분리하지 않고 문자열 포매팅으로 조립하고 있습니다.',
        timestamp,
      });
    }

    // 5. Dynamic ORDER BY / identifier interpolation (WARNING)
    if (
      /\bORDER\s+BY\b/i.test(line) &&
      (/(\+|\$\{|\.\s*\$|format\()/.test(line) || /f["'].*\{/.test(line))
    ) {
      findings.push({
        id: `orderby-${lineNo}`,
        ruleId: 'QG-201',
        severity: 'MEDIUM',
        line: lineNo,
        title: '동적 ORDER BY 컬럼명 화이트리스트 검증 필요',
        snippet: line.slice(0, 96),
        detail: '컬럼명·테이블명은 Prepared Statement로 바인딩할 수 없으므로 반드시 허용 목록(Allowlist) 매핑을 거쳐야 합니다.',
        timestamp,
      });
    }

    // 6. Unquoted numeric or LIKE wildcard pattern risk
    if (
      /LIKE\s+['"]?\s*%?\s*(\+|\$\{|\{)/i.test(line) &&
      !isBoundParamLine
    ) {
      findings.push({
        id: `like-${lineNo}`,
        ruleId: 'QG-202',
        severity: 'MEDIUM',
        line: lineNo,
        title: 'LIKE 검색 와일드카드 결합 주의',
        snippet: line.slice(0, 96),
        detail: "LIKE '%?%' 대신 LIKE ? 구문으로 작성하고, '%' 기호는 파라미터 값에만 붙여 전달하세요.",
        timestamp,
      });
    }

    // 7. Raw PHP variable inside double-quoted SQL
    if (
      hasSqlContext(line, normalized) &&
      /"[^"]*(?:WHERE|AND|OR|VALUES|SET|LIKE)[^"]*\$[a-zA-Z_]\w*[^"]*"/i.test(line)
    ) {
      findings.push({
        id: `php-embed-${lineNo}`,
        ruleId: 'QG-105',
        severity: 'HIGH',
        line: lineNo,
        title: '이중 따옴표 SQL 내부 PHP 변수 직접 삽입',
        snippet: line.slice(0, 96),
        detail: 'PDO prepare()와 execute() 바인딩으로 전환하세요.',
        timestamp,
      });
    }

    // 8. Check explicit password comparison without hashing hint (LOW educational note)
    if (/\bpassword\s*=\s*(\?|'|\")/i.test(line) && !/hash|bcrypt|argon/i.test(normalized)) {
      findings.push({
        id: `pw-hint-${lineNo}`,
        ruleId: 'QG-301',
        severity: 'LOW',
        line: lineNo,
        title: '추가 권장: 비밀번호 단방향 해시 비교 검토',
        snippet: line.slice(0, 96),
        detail: 'SQL 인젝션 방어와 별개로 비밀번호는 평문 대신 bcrypt/Argon2 해시로 검증하는 것이 안전합니다.',
        timestamp,
      });
    }
  });

  // Deduplicate by ruleId + line
  const dedupedMap = new Map<string, StaticFinding>();
  for (const item of findings) {
    dedupedMap.set(`${item.ruleId}-${item.line}`, item);
  }
  const deduped = Array.from(dedupedMap.values());

  const hasParameterizedQuery =
    PARAMETERIZED_PATTERNS.some((re) => re.test(normalized)) &&
    !/\bLIKE\s+['"]%\?%['"]/i.test(normalized);

  const highCount = deduped.filter((f) => f.severity === 'HIGH').length;
  const mediumCount = deduped.filter((f) => f.severity === 'MEDIUM').length;

  let staticRisk: RiskLevel = 'SAFE';
  if (highCount > 0) {
    staticRisk = 'CRITICAL';
  } else if (mediumCount > 0) {
    staticRisk = 'WARNING';
  } else if (sqlDetected && !hasParameterizedQuery) {
    staticRisk = 'WARNING';
    deduped.push({
      id: 'no-prepared',
      ruleId: 'QG-203',
      severity: 'MEDIUM',
      line: 1,
      title: 'Prepared Statement 바인딩 패턴 미확인',
      snippet: 'parameterized binding (? / $1 / %s tuple) not detected',
      detail: '명시적 문자열 결합은 보이지 않지만 안전한 파라미터 바인딩 구조도 확인되지 않았습니다.',
      timestamp,
    });
  } else if (sqlDetected && hasParameterizedQuery) {
    deduped.push({
      id: 'prepared-pass',
      ruleId: 'QG-PASS',
      severity: 'PASS',
      line: 1,
      title: 'Prepared Statement 파라미터 바인딩 확인',
      snippet: 'Parameterized query pattern detected',
      detail: '사용자 입력값이 SQL 구문과 분리되어 안전하게 바인딩되는 구조가 탐지되었습니다.',
      timestamp,
    });
  } else if (!sqlDetected) {
    deduped.push({
      id: 'no-sql',
      ruleId: 'QG-INFO',
      severity: 'PASS',
      line: 1,
      title: 'SQL 실행 패턴 없음 (일반 코드)',
      snippet: 'No SQL keywords flagged',
      detail: '정적 검사 기준에서 위험한 SQL 문자열 조립 패턴이 발견되지 않았습니다.',
      timestamp,
    });
  }

  // Sort findings so critical warnings and PASS confirmation appear first
  const severityOrder: Record<StaticFinding['severity'], number> = {
    HIGH: 0,
    MEDIUM: 1,
    PASS: 2,
    LOW: 3,
  };
  deduped.sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity]);

  let staticScore = 96;
  if (staticRisk === 'CRITICAL') {
    staticScore = clamp(32 - highCount * 8 - mediumCount * 4, 8, 32);
  } else if (staticRisk === 'WARNING') {
    staticScore = clamp(68 - mediumCount * 10, 42, 74);
  } else {
    staticScore = deduped.some((f) => f.ruleId === 'QG-301') ? 94 : 98;
  }

  const finished = typeof performance !== 'undefined' ? performance.now() : Date.now();
  return {
    findings: deduped,
    staticRisk,
    staticScore,
    hasParameterizedQuery,
    scannedLines: lines.length,
    elapsedMs: Math.max(1, Math.round(finished - started)),
  };
}

/**
 * Stage 2 (Demo Mode): Deterministic rich JSON report generator for reliable keynote demos.
 */
export function evaluateDemoAnalysis(
  code: string,
  stageId: StageId,
  staticResult: StaticScanResult
): AnalysisReport {
  const highFindings = staticResult.findings.filter((f) => f.severity === 'HIGH');
  const medFindings = staticResult.findings.filter((f) => f.severity === 'MEDIUM');
  const isSafe = staticResult.staticRisk === 'SAFE';
  const isWarning = staticResult.staticRisk === 'WARNING';

  if (stageId === 'stage1') {
    if (isSafe) {
      return {
        riskLevel: 'SAFE',
        score: 96,
        title: '로그인 우회 방어 완료 (Prepared Statement 적용)',
        summary:
          'username과 password가 SQL 문법과 완전히 분리된 플레이스홀더(?)로 바인딩되어 인증 우회 공격이 차단됩니다.',
        vulnerabilities: [],
        attackPayload: `' OR '1'='1' -- `,
        attackEffect:
          "공격자가 입력한 ' OR '1'='1' -- 전체가 단순 문자열 아이디로만 비교되므로, 일치하는 계정이 없어 로그인이 정상적으로 거부됩니다.",
        vulnerableCode: `const query =
  "SELECT id, username, role FROM users " +
  "WHERE username = '" + userId + "' " +
  "AND password = '" + password + "'";
const rows = await db.query(query);`,
        fixedCode: code.trim(),
        explanation:
          '데이터베이스 엔진이 SQL 실행 계획(AST)을 먼저 컴파일한 뒤 입력값을 순수 데이터로 전달하기 때문에, 어떤 특수문자를 넣어도 논리 조건(OR)으로 실행되지 않습니다.',
        defenseChecklist: [
          '문자열 결합(+) 없이 ? 플레이스홀더로 쿼리 구조 고정',
          '사용자 입력 배열([userId, password])을 별도 인자로 전달',
          '추가 권장: 운영 환경에서는 bcrypt/Argon2 해시로 비밀번호 비교',
        ],
        isPreparedStatement: true,
        source: 'demo',
      };
    }

    if (isWarning) {
      return {
        riskLevel: 'WARNING',
        score: staticResult.staticScore,
        title: '로그인 쿼리 방어 보완 필요',
        summary:
          '명시적인 문자열 결합 위험은 줄어들었으나, 안전한 Prepared Statement 파라미터 바인딩이 완전히 검증되지 않았습니다.',
        vulnerabilities: medFindings.map((f) => `${f.title} (${f.line}행)`),
        attackPayload: `admin' -- `,
        attackEffect:
          '바인딩이 누락된 경우 관리자 계정명 뒤에 SQL 주석(--)을 붙여 비밀번호 검증 절을 건너뛸 수 있습니다.',
        vulnerableCode: code.trim(),
        fixedCode: `async function login(req, res) {
  const userId = req.body.userId;
  const password = req.body.password;

  const query =
    "SELECT id, username, role FROM users " +
    "WHERE username = ? AND password = ?";

  const rows = await db.execute(query, [userId, password]);
  return rows.length > 0;
}`,
        explanation:
          'db.execute(query, [userId, password]) 형태로 쿼리 템플릿과 사용자 입력 배열을 명확하게 분리해야 완전한 방어가 됩니다.',
        defenseChecklist: [
          '모든 입력값을 ? 또는 $1 플레이스홀더로 치환',
          '두 번째 인자에 파라미터 배열 전달 여부 확인',
          '실패 횟수 제한(Rate Limit) 병행 권장',
        ],
        isPreparedStatement: false,
        source: 'demo',
      };
    }

    return {
      riskLevel: 'CRITICAL',
      score: 18,
      title: '치명적 인증 우회(SQL Injection) 취약점 탐지',
      summary:
        '로그인 SQL 쿼리에 사용자 입력이 문자열 결합(+)으로 직접 삽입되어 비밀번호 없이 관리자 계정으로 우회 로그인될 수 있습니다.',
      vulnerabilities:
        highFindings.length > 0
          ? highFindings.map((f) => `${f.title} (${f.line}행)`)
          : ['사용자 입력의 무검증 SQL 문자열 결합'],
      attackPayload: `' OR '1'='1' -- `,
      attackEffect:
        "WHERE username = '' OR '1'='1' -- ... 형태로 조건식이 항상 참(TRUE)이 되며, 뒷부분 비밀번호 검사가 주석 처리되어 첫 번째 계정(주로 관리자) 권한을 즉시 탈취합니다.",
      vulnerableCode: code.trim(),
      fixedCode: `async function login(req, res) {
  const userId = req.body.userId;
  const password = req.body.password;

  const query =
    "SELECT id, username, role FROM users " +
    "WHERE username = ? AND password = ?";

  const rows = await db.execute(query, [userId, password]);
  return rows.length > 0;
}`,
      explanation:
        '단순히 따옴표를 제거하는 블랙리스트 필터링은 우회가 쉽습니다. Prepared Statement를 사용해 SQL 코드와 사용자 데이터의 경계를 엔진 수준에서 분리하세요.',
      defenseChecklist: [
        '문자열 결합(+)·템플릿 리터럴(${}) 즉시 제거',
        'Prepared Statement(? 플레이스홀더 + 배열 인자)로 교체',
        '비밀번호는 DB 저장 전 단방향 해시(bcrypt/Argon2) 처리',
      ],
      isPreparedStatement: false,
      source: 'demo',
    };
  }

  if (stageId === 'stage2') {
    if (isSafe) {
      return {
        riskLevel: 'SAFE',
        score: 98,
        title: '검색창 LIKE 조회 방어 완료',
        summary:
          '검색어가 와일드카드(%)와 함께 파라미터 배열로만 전달되어 UNION SELECT 기반 데이터 유출 공격이 완전히 차단됩니다.',
        vulnerabilities: [],
        attackPayload: `%' UNION SELECT id, username, password_hash FROM users -- `,
        attackEffect:
          '공격 페이로드가 SQL 명령으로 파싱되지 않고 상품명 문자열 검색 값으로만 취급되어, 다른 테이블 정보가 절대 노출되지 않습니다.',
        vulnerableCode: `const sql = \`SELECT id, name, price FROM products
             WHERE name LIKE '%\${keyword}%'
             ORDER BY price ASC\`;
const [items] = await db.query(sql);`,
        fixedCode: code.trim(),
        explanation:
          "LIKE '%?%'처럼 따옴표 안에 물음표를 넣으면 바인딩이 동작하지 않습니다. 지금처럼 LIKE ? 로 작성하고 ['%' + keyword + '%']를 바인딩하는 것이 정석입니다.",
        defenseChecklist: [
          'LIKE ? 플레이스홀더로 쿼리 구조 고정',
          '검색 와일드카드(%)는 바인딩 변수 값 쪽에만 결합',
          '대량 스크래핑 방지를 위해 LIMIT 및 입력 길이 제한 권장',
        ],
        isPreparedStatement: true,
        source: 'demo',
      };
    }

    if (isWarning) {
      return {
        riskLevel: 'WARNING',
        score: staticResult.staticScore,
        title: '검색창 쿼리 와일드카드·바인딩 보완 필요',
        summary:
          'LIKE 검색 절 또는 동적 정렬 파라미터에 추가적인 바인딩·화이트리스트 검증이 필요합니다.',
        vulnerabilities: medFindings.map((f) => `${f.title} (${f.line}행)`),
        attackPayload: `%' UNION SELECT 1, version(), database() -- `,
        attackEffect:
          '와일드카드 처리 방식이나 정렬 컬럼이 안전하게 고정되지 않으면 UNION 주입이나 에러 기반 DB 정보 노출이 발생할 수 있습니다.',
        vulnerableCode: code.trim(),
        fixedCode: `async function searchProducts(req, res) {
  const keyword = String(req.query.q ?? '').trim();
  const sql = \`SELECT id, name, price FROM products
               WHERE name LIKE ?
               ORDER BY price ASC\`;

  const [items] = await db.execute(sql, [\`%\${keyword}%\`]);
  return res.json(items);
}`,
        explanation:
          'LIKE ? 문법과 함께 별도 파라미터 배열로 검색어를 전달하고, 정렬 옵션은 허용된 컬럼명 목록으로 매핑하세요.',
        defenseChecklist: [
          'WHERE name LIKE ? 형태로 파라미터 분리',
          "검색어 내부의 와일드카드 문자(%, _) 이스케이프 검토",
          'ORDER BY 컬럼은 허용 목록(Allowlist)으로만 선택',
        ],
        isPreparedStatement: false,
        source: 'demo',
      };
    }

    return {
      riskLevel: 'CRITICAL',
      score: 22,
      title: 'UNION 기반 전체 테이블 유출 위험 탐지',
      summary:
        '검색창 입력값(${keyword})이 LIKE 절에 직접 보간되어, 공격자가 UNION SELECT로 users 테이블의 계정 정보를 한 번에 조회할 수 있습니다.',
      vulnerabilities:
        highFindings.length > 0
          ? highFindings.map((f) => `${f.title} (${f.line}행)`)
          : ['LIKE 절 템플릿 리터럴 직접 보간'],
      attackPayload: `%' UNION SELECT id, username, password_hash FROM users -- `,
      attackEffect:
        '원래 상품 검색 결과 아래에 회원 테이블의 아이디·비밀번호 해시·이메일 목록이 그대로 합쳐져 JSON 응답으로 유출됩니다.',
      vulnerableCode: code.trim(),
      fixedCode: `async function searchProducts(req, res) {
  const keyword = String(req.query.q ?? '').trim();
  const sql = \`SELECT id, name, price FROM products
               WHERE name LIKE ?
               ORDER BY price ASC\`;

  const [items] = await db.execute(sql, [\`%\${keyword}%\`]);
  return res.json(items);
}`,
      explanation:
        '템플릿 리터럴은 가독성은 좋지만 SQL과 결합하면 문자열 결합(+)과 똑같이 취약합니다. 파라미터 배열로 분리하면 UNION 키워드가 무력화됩니다.',
      defenseChecklist: [
        "LIKE '%${keyword}%'를 LIKE ? 로 변경",
        'db.execute(sql, [`%${keyword}%`]) 파라미터 바인딩 적용',
        '응답 필드 최소화 및 DB 계정 최소 권한 원칙(SELECT 제한) 적용',
      ],
      isPreparedStatement: false,
      source: 'demo',
    };
  }

  // Stage 3: Free code analysis (language-aware heuristic demo response)
  const isPython = /\bdef\s+|\bcursor\.execute|\bf["']/.test(code);
  const isPhp = /<\?php|\$_GET|\$_POST|\$conn->/.test(code);
  const isJava = /\bPreparedStatement\b|\bResultSet\b|\bString\s+sql/.test(code);
  const isOrderByOnly =
    /\bORDER\s+BY\b/i.test(code) &&
    highFindings.length === 0 &&
    medFindings.some((f) => f.ruleId === 'QG-201');

  if (isSafe) {
    return {
      riskLevel: 'SAFE',
      score: 97,
      title: isJava
        ? '안전한 Java PreparedStatement 패턴 확인'
        : '안전한 파라미터 바인딩 SQL 패턴 확인',
      summary:
        '정적 검사 결과 SQL 명령어와 사용자 입력 데이터가 분리된 안전한 구조로 평가되었습니다.',
      vulnerabilities: [],
      attackPayload: `' OR 1=1; DROP TABLE students; -- `,
      attackEffect:
        '다중 쿼리(DROP TABLE)나 조건 우회 페이로드를 주입해도 데이터베이스 엔진이 순수 데이터 값으로 처리해 피해가 발생하지 않습니다.',
      vulnerableCode: code.trim(),
      fixedCode: code.trim(),
      explanation:
        'Prepared Statement는 SQL 인젝션에 대한 가장 근본적이고 검증된 방어 기법입니다. 모든 신규 쿼리에 동일한 원칙을 유지하세요.',
      defenseChecklist: [
        '플레이스홀더(?, $1, %s tuple) 바인딩 유지',
        'DB 계정 권한을 필요한 CRUD 작업으로 최소화',
        '에러 로그에 원시 SQL 쿼리와 개인정보가 노출되지 않도록 관리',
      ],
      isPreparedStatement: true,
      source: 'demo',
    };
  }

  if (isOrderByOnly || isWarning) {
    return {
      riskLevel: 'WARNING',
      score: staticResult.staticScore,
      title: isOrderByOnly
        ? '동적 ORDER BY 컬럼명 인젝션 주의'
        : 'SQL 쿼리 구조 추가 검증 필요',
      summary: isOrderByOnly
        ? 'ORDER BY 절에 외부 입력(sortColumn)이 직접 결합되어 있습니다. 선언해 둔 allowed 허용 목록 검사가 실제 적용되지 않았습니다.'
        : '고위험 문자열 삽입 패턴은 없지만 안전한 파라미터 바인딩 또는 화이트리스트 검증이 미흡합니다.',
      vulnerabilities: medFindings.map((f) => `${f.title} (${f.line}행)`),
      attackPayload: isOrderByOnly ? `(CASE WHEN 1=1 THEN total_price ELSE id END)` : `' OR 'a'='a`,
      attackEffect: isOrderByOnly
        ? '컬럼명 자리에 조건식(CASE WHEN)을 삽입하면 Blind SQL Injection으로 민감한 데이터를 한 글자씩 유추할 수 있습니다.'
        : '예외 상황이나 특수문자 입력 시 예상치 못한 쿼리 동작 또는 정보 노출이 발생할 수 있습니다.',
      vulnerableCode: code.trim(),
      fixedCode: isOrderByOnly
        ? `async function listOrders(sortColumn) {
  const allowed = ['created_at', 'total_price'];
  const safeSort = allowed.includes(sortColumn) ? sortColumn : 'created_at';
  const sql = \`SELECT id, total_price FROM orders ORDER BY \${safeSort}\`;
  return await db.execute(sql, []);
}`
        : `// 파라미터 바인딩 예시 (언어에 맞게 ? / $1 / %s 튜플 사용)
const sql = "SELECT id, name FROM records WHERE name = ?";
const rows = await db.execute(sql, [userInput]);`,
      explanation: isOrderByOnly
        ? '정렬 기준 컬럼명은 플레이스홀더로 바인딩되지 않기 때문에, 반드시 사전에 정의한 allowlist 배열(allowed.includes)로 검증한 뒤 매핑된 상수만 삽입해야 합니다.'
        : '외부 입력값이 SQL 구문에 직접 합쳐지지 않도록 파라미터 바인딩을 명시적으로 적용하세요.',
      defenseChecklist: [
        '동적 식별자(테이블명/컬럼명)는 엄격한 화이트리스트 통과 후 사용',
        '값(WHERE, LIKE, VALUES)은 100% Prepared Statement 바인딩',
        '입력값 타입·길이 검증을 API 진입점에서 수행',
      ],
      isPreparedStatement: false,
      source: 'demo',
    };
  }

  // CRITICAL for free code (Python / PHP / JS)
  const fixedSample = isPython
    ? `def find_student(cursor, student_name):
    query = "SELECT id, name, dept FROM students WHERE name = %s"
    cursor.execute(query, (student_name,))
    return cursor.fetchall()`
    : isPhp
      ? `<?php
$id = (int) ($_GET['id'] ?? 0);
$stmt = $conn->prepare("DELETE FROM posts WHERE post_id = ?");
$stmt->bind_param("i", $id);
$stmt->execute();
?>`
      : `const query = "SELECT id, name FROM users WHERE name = ?";
const rows = await db.execute(query, [userInput]);`;

  return {
    riskLevel: 'CRITICAL',
    score: isPhp ? 14 : 20,
    title: isPython
      ? 'Python f-string SQL 인젝션 취약점 탐지'
      : isPhp
        ? 'PHP 문자열 결합 DELETE 인젝션 위험 탐지'
        : 'SQL 인젝션 고위험 패턴 탐지',
    summary: isPython
      ? 'Python f-string으로 SQL 쿼리 안에 변수를 직접 넣어 임의 데이터 조회 및 인증 우회가 가능합니다.'
      : isPhp
        ? 'GET 파라미터가 검증 없이 DELETE 쿼리에 결합되어 전체 게시글이 삭제될 수 있는 치명적 취약점입니다.'
        : '사용자 입력값이 SQL 문자열에 직접 결합되어 쿼리 구조를 조작할 수 있습니다.',
    vulnerabilities:
      highFindings.length > 0
        ? highFindings.map((f) => `${f.title} (${f.line}행)`)
        : ['외부 입력의 직접 SQL 문자열 삽입'],
    attackPayload: isPhp ? `1 OR 1=1` : `김철수' OR 1=1 --`,
    attackEffect: isPhp
      ? 'DELETE FROM posts WHERE post_id = 1 OR 1=1 이 실행되어 데이터베이스의 모든 게시글 행이 한 번에 삭제됩니다.'
      : 'WHERE 조건이 항상 참(TRUE)으로 바뀌어 의도하지 않은 전체 레코드가 조회되거나 데이터 변조로 이어집니다.',
    vulnerableCode: code.trim(),
    fixedCode: fixedSample,
    explanation: isPython
      ? 'Python DB-API에서는 f-string 대신 %s(또는 sqlite3는 ?) 플레이스홀더와 튜플 인자 (student_name,)를 사용해 값을 분리해야 합니다.'
      : isPhp
        ? '정수형 ID는 (int) 형변환과 함께 반드시 prepare() + bind_param()을 적용해 쿼리를 보호하세요.'
        : 'Prepared Statement(? / $1 플레이스홀더)를 적용하면 어떤 입력이 들어와도 SQL 문법이 변경되지 않습니다.',
    defenseChecklist: [
      isPython ? 'f-string·.format() 제거 후 cursor.execute(sql, (param,)) 사용' : '문자열 결합/직접 삽입 즉시 제거',
      'Prepared Statement 바인딩으로 쿼리 구조와 데이터 분리',
      '데이터 변경(DELETE/UPDATE) API에는 권한 검증 및 최소 권한 계정 적용',
    ],
    isPreparedStatement: false,
    source: 'demo',
  };
}

/**
 * Game HP transition helper for the defense simulator.
 */
export function computeNextHp(
  currentHp: number,
  riskLevel: RiskLevel,
  hadPreviousVulnerability: boolean
): HpTransition {
  if (riskLevel === 'SAFE') {
    const healed = Math.max(0, 100 - currentHp);
    const nextHp = 100;
    return {
      nextHp,
      delta: healed,
      defenseSuccess: true,
      stageCleared: true,
    };
  }

  if (riskLevel === 'WARNING') {
    const drop = currentHp > 70 ? 20 : 10;
    const nextHp = clamp(currentHp - drop, 40, 100);
    return {
      nextHp,
      delta: nextHp - currentHp,
      defenseSuccess: false,
      stageCleared: false,
    };
  }

  // CRITICAL hit
  const drop = hadPreviousVulnerability ? 15 : 48;
  const nextHp = clamp(currentHp - drop, 15, 100);
  return {
    nextHp,
    delta: nextHp - currentHp,
    defenseSuccess: false,
    stageCleared: false,
  };
}

export function getRiskMeta(level: RiskLevel): {
  label: string;
  korean: string;
  color: string;
  bgSoft: string;
  borderSoft: string;
} {
  switch (level) {
    case 'SAFE':
      return {
        label: 'SAFE',
        korean: '안전',
        color: '#22C55E',
        bgSoft: 'rgba(34, 197, 94, 0.12)',
        borderSoft: 'rgba(34, 197, 94, 0.35)',
      };
    case 'WARNING':
      return {
        label: 'WARNING',
        korean: '주의',
        color: '#F59E0B',
        bgSoft: 'rgba(245, 158, 11, 0.12)',
        borderSoft: 'rgba(245, 158, 11, 0.35)',
      };
    case 'CRITICAL':
      return {
        label: 'CRITICAL',
        korean: '위험',
        color: '#EF4444',
        bgSoft: 'rgba(239, 68, 68, 0.12)',
        borderSoft: 'rgba(239, 68, 68, 0.35)',
      };
  }
}
