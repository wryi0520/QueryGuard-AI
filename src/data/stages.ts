import { StageDefinition } from '../types/security';

export const STAGES: StageDefinition[] = [
  {
    id: 'stage1',
    shortLabel: 'Stage 1',
    title: '로그인 우회 방어',
    objective: '문자열 결합(+)으로 만든 로그인 SQL 쿼리를 Prepared Statement로 수정해 인증 우회를 차단하세요.',
    language: 'JavaScript (Node.js / MySQL)',
    hint: "아이디 입력에 ' OR '1'='1' -- 가 들어오면 비밀번호 검증 없이 관리자 계정이 반환됩니다. ? 플레이스홀더와 배열 바인딩을 사용하세요.",
    initialCode: `// [취약] 사용자 입력을 문자열 결합(+)으로 SQL에 직접 삽입
async function login(req, res) {
  const userId = req.body.userId;
  const password = req.body.password;

  const query =
    "SELECT id, username, role FROM users " +
    "WHERE username = '" + userId + "' " +
    "AND password = '" + password + "'";

  const rows = await db.query(query);
  return rows.length > 0;
}`,
    referenceFix: `// [안전] Prepared Statement(? 플레이스홀더)로 코드와 데이터 분리
async function login(req, res) {
  const userId = req.body.userId;
  const password = req.body.password;

  const query =
    "SELECT id, username, role FROM users " +
    "WHERE username = ? AND password = ?";

  const rows = await db.execute(query, [userId, password]);
  return rows.length > 0;
}`,
    exampleAttackInput: `' OR '1'='1' -- `,
    exampleAttackPreview: `SELECT id, username, role FROM users WHERE username = '' OR '1'='1' -- ' AND password = '...'`,
    safeQueryPreview: `PREPARE stmt FROM 'SELECT id, username, role FROM users WHERE username = ? AND password = ?';\n-- 입력값 "' OR '1'='1' --" 는 SQL 명령어가 아닌 단순 문자열 리터럴로 비교됨`,
  },
  {
    id: 'stage2',
    shortLabel: 'Stage 2',
    title: '검색창 조회 방어',
    objective: '템플릿 리터럴(${keyword})로 구성된 LIKE 검색 쿼리를 안전한 바인딩 쿼리로 변경해 데이터 유출을 막으세요.',
    language: 'JavaScript (Node.js / MySQL)',
    hint: "검색어에 %' UNION SELECT username, email, role FROM users -- 를 넣으면 전체 회원 정보가 노출됩니다. LIKE ? 와 ['%' + keyword + '%'] 형태로 분리하세요.",
    initialCode: `// [취약] 템플릿 리터럴로 검색어를 LIKE 절에 직접 삽입
async function searchProducts(req, res) {
  const keyword = req.query.q;
  const sql = \`SELECT id, name, price FROM products
               WHERE name LIKE '%\${keyword}%'
               ORDER BY price ASC\`;

  const [items] = await db.query(sql);
  return res.json(items);
}`,
    referenceFix: `// [안전] LIKE 와일드카드는 파라미터 값으로만 전달
async function searchProducts(req, res) {
  const keyword = String(req.query.q ?? '').trim();
  const sql = \`SELECT id, name, price FROM products
               WHERE name LIKE ?
               ORDER BY price ASC\`;

  const [items] = await db.execute(sql, [\`%\${keyword}%\`]);
  return res.json(items);
}`,
    exampleAttackInput: `%' UNION SELECT id, username, password_hash FROM users -- `,
    exampleAttackPreview: `SELECT id, name, price FROM products WHERE name LIKE '%%' UNION SELECT id, username, password_hash FROM users -- %' ORDER BY price ASC`,
    safeQueryPreview: `PREPARE stmt FROM 'SELECT id, name, price FROM products WHERE name LIKE ? ORDER BY price ASC';\n-- UNION SELECT 구문이 포함된 문자열 전체가 상품명 검색어로만 처리됨`,
  },
  {
    id: 'stage3',
    shortLabel: 'Stage 3',
    title: '자유 코드 진단',
    objective: 'Python, Java, PHP, JavaScript 등 어떤 언어의 SQL 코드든 직접 붙여넣어 실시간 정적 검사 및 AI 진단을 수행하세요.',
    language: 'Multi-language (JS / Python / Java / PHP)',
    hint: '아래 빠른 예제 버튼으로 다양한 언어의 취약/안전 패턴을 비교하거나, 직접 작성한 백엔드 코드를 진단할 수 있습니다.',
    initialCode: `# [예제] Python f-string으로 SQL 쿼리를 직접 조립
def find_student(cursor, student_name):
    query = f"SELECT id, name, dept FROM students WHERE name = '{student_name}'"
    cursor.execute(query)
    return cursor.fetchall()`,
    referenceFix: `# [안전] Python DB-API 파라미터 바인딩 (%s, tuple)
def find_student(cursor, student_name):
    query = "SELECT id, name, dept FROM students WHERE name = %s"
    cursor.execute(query, (student_name,))
    return cursor.fetchall()`,
    exampleAttackInput: `김철수' OR 1=1 --`,
    exampleAttackPreview: `SELECT id, name, dept FROM students WHERE name = '김철수' OR 1=1 --'`,
    safeQueryPreview: `cursor.execute("SELECT id, name, dept FROM students WHERE name = %s", (student_name,))\n-- 튜플 바인딩으로 쿼리 구조 변경이 원천 차단됨`,
  },
];

export interface FreePreset {
  id: string;
  label: string;
  code: string;
}

export const STAGE3_PRESETS: FreePreset[] = [
  {
    id: 'python-vuln',
    label: 'Python f-string (취약)',
    code: `def find_student(cursor, student_name):
    query = f"SELECT id, name, dept FROM students WHERE name = '{student_name}'"
    cursor.execute(query)
    return cursor.fetchall()`,
  },
  {
    id: 'java-safe',
    label: 'Java PreparedStatement (안전)',
    code: `String sql = "SELECT id, name FROM students WHERE email = ?";
try (PreparedStatement pstmt = conn.prepareStatement(sql)) {
    pstmt.setString(1, userEmail);
    ResultSet rs = pstmt.executeQuery();
}`,
  },
  {
    id: 'php-vuln',
    label: 'PHP 직접 삽입 (취약)',
    code: `<?php
$id = $_GET['id'];
$sql = "DELETE FROM posts WHERE post_id = " . $id;
$conn->query($sql);
?>`,
  },
  {
    id: 'pg-warn',
    label: 'ORDER BY 동적 정렬 (주의)',
    code: `async function listOrders(sortColumn) {
  const allowed = ['created_at', 'total_price'];
  const sql = "SELECT id, total_price FROM orders ORDER BY " + sortColumn;
  return await db.execute(sql, []);
}`,
  },
];
