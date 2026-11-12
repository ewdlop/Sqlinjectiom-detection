import { parse } from 'acorn';

export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type Confidence = '高' | '中' | '低';

export interface AstNode {
  type: string;
  start?: number;
  end?: number;
  line?: number;
  column?: number;
  preview: string;
  children: AstNode[];
}

export type AstAnalysis =
  | { status: 'ready'; root: AstNode; nodeCount: number; truncated: boolean }
  | { status: 'unsupported'; message: string }
  | { status: 'error'; message: string; line?: number; column?: number };

type SqlParserInstance = {
  astify: (source: string, options: { database: string; parseOptions: { includeLocations: boolean } }) => unknown;
};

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

function isParserNode(value: unknown): value is Record<string, unknown> & { type: string; start: number; end: number } {
  return typeof value === 'object' && value !== null
    && typeof (value as { type?: unknown }).type === 'string'
    && typeof (value as { start?: unknown }).start === 'number'
    && typeof (value as { end?: unknown }).end === 'number';
}

export function parseJavaScriptAst(source: string, language: string): AstAnalysis {
  if (language !== 'JavaScript') {
    return { status: 'unsupported', message: `AST 樹目前僅支援 JavaScript；${language} 仍可使用原有靜態安全規則檢查。` };
  }

  if (!source.trim()) {
    return { status: 'error', message: '請先輸入 JavaScript 程式碼。' };
  }

  let parsed: unknown;
  try {
    parsed = parse(source, { ecmaVersion: 'latest', sourceType: 'module', allowHashBang: true });
  } catch (moduleError) {
    try {
      parsed = parse(source, { ecmaVersion: 'latest', sourceType: 'script', allowHashBang: true, allowReturnOutsideFunction: true });
    } catch (scriptError) {
      const error = scriptError instanceof Error
        ? scriptError
        : moduleError instanceof Error ? moduleError : new Error('無法解析此 JavaScript 片段。');
      const location = (error as Error & { loc?: { line: number; column: number } }).loc;
      return {
        status: 'error',
        message: error.message || '無法解析此 JavaScript 片段。請檢查語法後再試。',
        ...(location ? { line: location.line, column: location.column + 1 } : {}),
      };
    }
  }

  const maxNodes = 1200;
  const maxDepth = 18;
  let nodeCount = 0;
  let truncated = false;
  const lineStarts = [0];
  for (let i = 0; i < source.length; i++) if (source[i] === '\n') lineStarts.push(i + 1);

  const locationOf = (offset: number) => {
    let low = 0;
    let high = lineStarts.length;
    while (low + 1 < high) {
      const mid = (low + high) >>> 1;
      if (lineStarts[mid] <= offset) low = mid;
      else high = mid;
    }
    return { line: low + 1, column: offset - lineStarts[low] + 1 };
  };

  const collect = (value: unknown, depth: number): AstNode | null => {
    if (!isParserNode(value)) return null;
    if (nodeCount >= maxNodes || depth > maxDepth) {
      truncated = true;
      return null;
    }

    nodeCount++;
    const children: AstNode[] = [];
    for (const [key, child] of Object.entries(value)) {
      if (key === 'start' || key === 'end' || key === 'loc' || key === 'type') continue;
      if (Array.isArray(child)) {
        for (const item of child) {
          const parsedChild = collect(item, depth + 1);
          if (parsedChild) children.push(parsedChild);
        }
      } else {
        const parsedChild = collect(child, depth + 1);
        if (parsedChild) children.push(parsedChild);
      }
    }

    const location = locationOf(value.start);
    const preview = source.slice(value.start, value.end).replace(/\s+/g, ' ').trim().slice(0, 96);
    return { type: value.type, start: value.start, end: value.end, ...location, preview, children };
  };

  const root = collect(parsed, 0);
  if (!root) return { status: 'error', message: '無法建立語法樹；程式碼可能超出解析器限制。' };
  return { status: 'ready', root, nodeCount, truncated };
}

export async function parseSqlAst(source: string, dialect: string): Promise<AstAnalysis> {
  if (!source.trim()) return { status: 'error', message: '請先輸入 SQL 程式碼。' };
  const databaseByDialect: Record<string, string> = {
    PostgreSQL: 'Postgresql',
    MySQL: 'MySQL',
    SQLite: 'SQLite',
  };
  const database = databaseByDialect[dialect];
  if (!database) return { status: 'unsupported', message: `目前不支援 ${dialect} SQL 方言的 AST 解析。` };

  let parsed: unknown;
  try {
    const parserModule = database === 'Postgresql'
      ? await import('node-sql-parser/build/postgresql.js')
      : database === 'MySQL'
        ? await import('node-sql-parser/build/mysql.js')
        : await import('node-sql-parser/build/sqlite.js');
    const moduleInterop = parserModule as unknown as {
      Parser?: new () => SqlParserInstance;
      default?: { Parser?: new () => SqlParserInstance };
    };
    const Parser = moduleInterop.Parser ?? moduleInterop.default?.Parser;
    if (!Parser) throw new Error(`無法載入 ${dialect} SQL parser。`);
    parsed = new Parser().astify(source, { database, parseOptions: { includeLocations: true } });
  } catch (error) {
    const details = error as Error & {
      location?: { start?: { line: number; column: number } };
      loc?: { line: number; column: number };
      hash?: { loc?: { start?: { line: number; column: number } } };
    };
    const location = details.location?.start ?? details.hash?.loc?.start ?? details.loc;
    return {
      status: 'error',
      message: details.message || 'SQL 語法解析失敗，請檢查查詢內容與所選方言。',
      ...(location ? { line: location.line, column: location.column } : {}),
    };
  }

  const maxNodes = 1200;
  const maxDepth = 18;
  let nodeCount = 0;
  let truncated = false;
  const isObject = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null;
  const nodeLabel = (key: string) => key.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/[_-]/g, ' ');

  const build = (value: unknown, key: string, depth: number): AstNode | null => {
    if (nodeCount >= maxNodes || depth > maxDepth) {
      truncated = true;
      return null;
    }
    if (Array.isArray(value)) {
      const children = value.map((item, index) => build(item, `${nodeLabel(key)} ${index + 1}`, depth + 1)).filter((node): node is AstNode => node !== null);
      if (!children.length) return null;
      nodeCount++;
      return { type: nodeLabel(key), preview: `${children.length} 項`, children };
    }
    if (!isObject(value)) return null;

    const type = typeof value.type === 'string' ? value.type : nodeLabel(key);
    const literalString = /(?:string|date|time|timestamp|hex|bit)_?/i.test(type);
    const metadataKeys = new Set(['type', 'loc', 'start', 'end', 'comments', 'leadingComments', 'trailingComments']);
    const scalarParts: string[] = [];
    const children: AstNode[] = [];
    for (const [childKey, child] of Object.entries(value)) {
      if (metadataKeys.has(childKey) || child == null) continue;
      if (Array.isArray(child) || isObject(child)) {
        const parsedChild = build(child, childKey, depth + 1);
        if (parsedChild) children.push(parsedChild);
      } else if (['operator', 'table', 'column', 'db', 'schema', 'as', 'alias', 'join', 'keyword', 'name', 'value', 'flag', 'kind'].includes(childKey)) {
        const safeValue = literalString && childKey === 'value' ? '[字串常值已隱去]' : String(child);
        scalarParts.push(`${nodeLabel(childKey)}=${safeValue}`);
      }
    }

    nodeCount++;
    const location = value.loc as { start?: { offset?: number; line?: number; column?: number }; end?: { offset?: number } } | undefined;
    const start = location?.start?.offset;
    const end = location?.end?.offset;
    const line = location?.start?.line;
    const column = location?.start?.column;
    return {
      type,
      ...(typeof start === 'number' ? { start } : {}),
      ...(typeof end === 'number' ? { end } : {}),
      ...(typeof line === 'number' ? { line } : {}),
      ...(typeof column === 'number' ? { column } : {}),
      preview: scalarParts.slice(0, 3).join(' · ').slice(0, 96),
      children,
    };
  };

  const root = build(parsed, 'SQL Statements', 0);
  if (!root) return { status: 'error', message: '無法建立 SQL AST；語法樹可能超出顯示限制。' };
  return { status: 'ready', root, nodeCount, truncated };
}

export async function parseSourceAst(source: string, language: string, dialect: string): Promise<AstAnalysis> {
  if (language === 'JavaScript') return parseJavaScriptAst(source, language);
  if (language === 'SQL') return parseSqlAst(source, dialect);
  return { status: 'unsupported', message: `AST 樹目前支援 JavaScript 與 SQL；${language} 仍可使用原有靜態安全規則檢查。` };
}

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
