export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type Confidence = '高' | '中' | '低';

export interface Finding {
  id: string;
  ruleId: string;
  severity: Severity;
  confidence: Confidence;
  title: string;
  category: string;
  line: number;
  snippet: string;
  explanation: string;
  recommendation: string;
  fixCode: string;
}

export interface ScanOptions {
  language: string;
  framework: string;
  dialect: string;
}

const severityRank: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };
const sqlWords = /\b(?:SELECT|INSERT|UPDATE|DELETE|REPLACE|WHERE|FROM|JOIN|CREATE|ALTER|DROP)\b/i;
const querySinks = /(?:\b(?:query|execute|exec|raw|rawQuery|prepareStatement|queryRawUnsafe)\s*\(|\.\$queryRawUnsafe\s*\()/i;
const dynamicSql = /(?:\+\s*(?:[A-Za-z_$({]|$)|\$\{[^}]+\}|%s|\.format\s*\(|%\s*\([^)]+\)s)/i;
const requestInput = /\b(?:req|request)\.(?:body|query|params)\b|\b(?:request|input)\.(?:GET|POST|query_params|args)\b|\$_(?:GET|POST|REQUEST)\b/i;

function fixForSqlInjection(options: ScanOptions): string {
  const placeholder = options.dialect === 'MySQL' || options.dialect === 'SQLite' ? '?' : '$1';
  const valueArgument = options.dialect === 'MySQL' || options.dialect === 'SQLite' ? '[userId]' : '[userId]';
  if (options.language === 'Python') {
    return "cursor.execute(\n    'SELECT * FROM users WHERE id = %s',\n    (user_id,)\n)";
  }
  if (options.language === 'PHP') {
    return "$stmt = $pdo->prepare('SELECT * FROM users WHERE id = :id');\n$stmt->execute(['id' => $userId]);";
  }
  if (options.language === 'Java') {
    return 'PreparedStatement stmt = connection.prepareStatement(\n    "SELECT * FROM users WHERE id = ?"\n);\nstmt.setLong(1, userId);';
  }
  if (options.language === 'SQL') {
    return `-- Bind ${placeholder} as a parameter in your application;\n-- do not concatenate user input into this query.\nSELECT * FROM users WHERE id = ${placeholder};`;
  }
  const query = options.dialect === 'MySQL' || options.dialect === 'SQLite'
    ? 'const [rows] = await db.query(\n  "SELECT * FROM users WHERE id = ?",\n  [userId]\n);'
    : `const result = await db.query(\n  "SELECT * FROM users WHERE id = ${placeholder}",\n  ${valueArgument}\n);`;
  return query;
}

function fixForSecret(options: ScanOptions): string {
  if (options.language === 'Python') return 'import os\n\ndatabase_password = os.environ["DATABASE_PASSWORD"]';
  if (options.language === 'PHP') return "$databasePassword = getenv('DATABASE_PASSWORD');";
  if (options.language === 'Java') return 'String databasePassword = System.getenv("DATABASE_PASSWORD");';
  return 'const databasePassword = process.env.DATABASE_PASSWORD;';
}

function contextFor(options: ScanOptions): string {
  return options.framework && options.framework !== '一般程式碼'
    ? `使用 ${options.framework} 時，請確認該框架的安全查詢 API 與參數綁定方式。`
    : '依使用的資料庫驅動程式確認參數佔位符與綁定方式。';
}

export function analyzeCode(source: string, options: ScanOptions): Finding[] {
  const lines = source.replace(/\r\n?/g, '\n').split('\n');
  const findings: Finding[] = [];
  const seen = new Set<string>();

  const add = (finding: Omit<Finding, 'id'>) => {
    const key = `${finding.ruleId}:${finding.line}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({ ...finding, id: `${finding.ruleId}-${finding.line}` });
  };

  lines.forEach((line, index) => {
    const currentLine = index + 1;
    const snippet = line.trim().slice(0, 220) || '(空白行)';
    const context = lines.slice(Math.max(0, index - 1), Math.min(lines.length, index + 2)).join('\n');
    const hasSql = sqlWords.test(context);
    const hasSinkOnLine = querySinks.test(line);
    const dynamicOnLine = dynamicSql.test(line);
    const interpolatedSql = /\b(?:f|fr|rf)["'][^\n]*(?:SELECT|INSERT|UPDATE|DELETE)[^\n]*\{[^}]+\}/i.test(line)
      || /(?:SELECT|INSERT|UPDATE|DELETE)[^\n]*\$\{[^}]+\}/i.test(line)
      || /(?:SELECT|INSERT|UPDATE|DELETE)[^\n]*\$[A-Za-z_][A-Za-z0-9_]*/i.test(line);
    const rawSqlConcat = hasSql && dynamicOnLine && (sqlWords.test(line) || hasSinkOnLine || /\b(?:const|let|var|sql|query)\b/i.test(context));
    const directRequestInput = hasSinkOnLine && hasSql && requestInput.test(line) && !/(?:\?|\$\d+|:[A-Za-z_][\w]*|%s|\?\s*[,)]|\bexecute\s*\([^)]*,)/i.test(line);

    if ((rawSqlConcat || interpolatedSql || directRequestInput) && /(?:SELECT|INSERT|UPDATE|DELETE|WHERE)/i.test(context)) {
      add({
        ruleId: 'SQLP-001',
        severity: 'high',
        confidence: interpolatedSql || rawSqlConcat ? '高' : '中',
        title: 'SQL 查詢可能直接拼接動態輸入',
        category: 'SQL Injection',
        line: currentLine,
        snippet,
        explanation: '查詢內容看起來包含字串拼接或內插值。若該值可受使用者控制，攻擊者可能改變 SQL 語句的結構。靜態規則無法確認資料來源與執行路徑，請人工核對。',
        recommendation: `改用參數化查詢，讓資料庫將輸入視為資料而非 SQL 語法。${contextFor(options)}`,
        fixCode: fixForSqlInjection(options),
      });
    }

    const credentialAssignment = /\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token)\b\s*[:=]\s*["'][^"']{4,}["']/i.test(line);
    const obviousPlaceholder = /(?:example|placeholder|your[_ -]|change[_ -]?me|dummy|process\.env|os\.environ|getenv|<[^>]+>)/i.test(line);
    if (credentialAssignment && !obviousPlaceholder) {
      add({
        ruleId: 'SQLP-002',
        severity: 'high',
        confidence: '中',
        title: '程式碼中疑似有硬編碼憑證',
        category: 'Secrets',
        line: currentLine,
        snippet: line.replace(/(["'])([^"']{4,})(["'])/g, '$1[已隱去]$3').trim().slice(0, 220),
        explanation: '偵測到看似以字串常值設定的密碼、金鑰或權杖。若此值是真實憑證，提交至版本庫可能造成外洩。',
        recommendation: '將秘密移至環境變數或秘密管理服務；若憑證曾提交或分享，請立即輪替。',
        fixCode: fixForSecret(options),
      });
    }

    if (/\bGRANT\s+ALL\s+PRIVILEGES?\s+ON\s+\*\.\*/i.test(line)) {
      add({
        ruleId: 'SQLP-003',
        severity: 'high',
        confidence: '高',
        title: '資料庫帳號可能具有過寬權限',
        category: 'Least Privilege',
        line: currentLine,
        snippet,
        explanation: '將所有權限授予所有資料庫會擴大憑證遭竊或應用程式被利用時的影響範圍。',
        recommendation: '為應用程式建立專用帳號，只授予其必要資料庫與必要操作權限；避免使用管理員帳號。',
        fixCode: '-- 建立專用的應用程式資料庫帳號，\n-- 僅授予所需資料表與操作（例如 SELECT、INSERT）。\n-- 避免 GRANT ALL ON *.*。',
      });
    }

    if (/\b(?:db_?user|database_?user|username)\b\s*[:=]\s*["'](?:root|admin|sa)["']/i.test(line)) {
      add({
        ruleId: 'SQLP-004',
        severity: 'medium',
        confidence: '中',
        title: '可能使用高權限資料庫帳號',
        category: 'Least Privilege',
        line: currentLine,
        snippet,
        explanation: '帳號名稱看起來像資料庫管理員或預設超級使用者。僅憑帳號名稱無法確認實際權限。',
        recommendation: '檢查該帳號的實際授權，並改用僅具備應用程式所需權限的專用帳號。',
        fixCode: 'DB_USER=app_runtime_user\n# 在資料庫端將此帳號限制於必要資料庫與操作。',
      });
    }

    const exposesError = /(?:\.(?:send|json|write)\s*\(\s*(?:err|error|exception|e)\b|\b(?:print|console\.(?:log|error))\s*\(\s*(?:err|error|exception|e)\b)/i.test(line);
    const databaseContext = /(?:sql|database|\bdb(?:_|\b)|mysql|postgres|sqlite|query|cursor)/i.test(context)
      || /(?:database|\bdb(?:_|\b)|mysql|postgres|sqlite|query|cursor)/i.test(source);
    if (exposesError && databaseContext) {
      add({
        ruleId: 'SQLP-005',
        severity: 'medium',
        confidence: '中',
        title: '錯誤處理可能洩露資料庫細節',
        category: 'Error Handling',
        line: currentLine,
        snippet,
        explanation: '將原始例外直接回傳給使用者或寫入一般輸出，可能暴露 SQL、資料表名稱、連線資訊或內部路徑。',
        recommendation: '對使用者回傳通用錯誤訊息；詳細例外只寫入受控且不含秘密的伺服器日誌。',
        fixCode: 'catch (error) {\n  logger.error("Database operation failed", { requestId });\n  return response.status(500).json({ message: "Request could not be completed" });\n}',
      });
    }
  });

  return findings.sort((a, b) => severityRank[a.severity] - severityRank[b.severity] || a.line - b.line);
}
