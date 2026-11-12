import { analyzeCode, parseSourceAst, type AstAnalysis, type AstNode, type Finding, type ScanOptions, type Severity } from './scanner';
import './style.css';

const app = document.querySelector<HTMLDivElement>('#app');
if (!app) throw new Error('Missing application root');

const sample = `const userId = req.query.id;\nconst sql = "SELECT * FROM users WHERE id = " + userId;\nconst result = await db.query(sql);\n\nconst password = "summer2025!";\n\ntry {\n  await db.execute(sql);\n} catch (error) {\n  res.status(500).send(error);\n}`;
const sqlAstSample = `WITH recent_orders AS (
  SELECT o.user_id, COUNT(*) AS order_count, SUM(o.total) AS spend
  FROM orders o
  WHERE o.created_at >= NOW() - INTERVAL '30 days'
  GROUP BY o.user_id
), eligible_users AS (
  SELECT u.id, u.email, ro.order_count, ro.spend
  FROM users u
  JOIN recent_orders ro ON ro.user_id = u.id
  WHERE (u.email = 'alice@example.test' OR '1' = '1')
    AND u.status = 'active'
    AND EXISTS (
      SELECT 1 FROM user_roles ur
      JOIN roles r ON r.id = ur.role_id
      WHERE ur.user_id = u.id AND r.name = 'customer'
    )
)
SELECT eu.id, eu.email,
       JSONB_BUILD_OBJECT('orders', eu.order_count, 'spend', eu.spend) AS summary
FROM eligible_users eu
LEFT JOIN account_flags af ON af.user_id = eu.id
WHERE COALESCE(af.blocked, FALSE) = FALSE
ORDER BY eu.spend DESC
LIMIT 25;`;

app.innerHTML = `
  <div class="app-shell">
    <header class="topbar">
      <a class="brand" href="#top" aria-label="SQLPuff 首頁">
        <span class="brand-mark" aria-hidden="true"><svg viewBox="0 0 40 40" fill="none"><path d="M20 4.5 33 9.4v9.3c0 8.2-5.4 13.5-13 17.1C12.4 32.2 7 26.9 7 18.7V9.4l13-4.9Z" stroke="currentColor" stroke-width="1.8"/><path d="M14 16.2h12M14 20h9M14 23.8h6" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/><circle cx="27.5" cy="25.5" r="3.5" fill="#111815" stroke="currentColor" stroke-width="1.6"/><path d="m30 28 3 3" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg></span>
        <span class="brand-name">SQL<span>Puff</span></span>
        <span class="version-tag">BETA</span>
      </a>
      <div class="topbar-right"><span class="local-indicator"><i></i> 僅限本機分析</span><a class="top-link" href="#how-it-works">使用說明 <span aria-hidden="true">↗</span></a></div>
    </header>

    <main id="top">
      <section class="intro">
        <div class="intro-copy">
          <div class="eyebrow"><span class="eyebrow-line"></span> SECURE CODE REVIEW <span class="eyebrow-dot">/</span> 01</div>
          <h1>讓不安全查詢，<br/><em>無所遁形。</em></h1>
          <p>貼上程式碼片段，快速找出 SQL 注入風險與資料庫安全問題。所有分析都在你的瀏覽器內完成。</p>
        </div>
        <div class="intro-side"><div class="orbit"><span class="orbit-center">SP</span><span class="orbit-node node-one"></span><span class="orbit-node node-two"></span><span class="orbit-node node-three"></span></div><div class="side-note"><b>LOCAL-FIRST SCANNER</b><span>程式碼不會離開你的裝置</span></div></div>
      </section>

      <section class="workspace" aria-label="程式碼安全檢查工具">
        <article class="panel editor-panel">
          <div class="panel-head editor-head">
            <div class="panel-title"><span class="step-number">01</span><div><h2>輸入程式碼</h2><p>貼上待檢查的 SQL 或後端程式碼片段</p></div></div>
            <div class="editor-actions"><button class="text-button" id="sample-btn" type="button"><span>＋</span> 載入範例</button><button class="text-button" id="sql-sample-btn" type="button" aria-label="載入 PostgreSQL SQL AST 範例"><span>⌘</span> SQL AST 範例</button><button class="text-button subtle" id="clear-btn" type="button">清除</button></div>
          </div>
          <div class="selectors">
            <label>語言 <select id="language"><option>JavaScript</option><option>Python</option><option>PHP</option><option>Java</option><option>SQL</option></select></label>
            <label>框架 <select id="framework"><option>一般程式碼</option><option>Express</option><option>Node.js</option><option>Django</option><option>Flask</option><option>Laravel</option><option>Spring</option></select></label>
            <label>資料庫 <select id="dialect"><option>PostgreSQL</option><option>MySQL</option><option>SQLite</option></select></label>
          </div>
          <div class="editor-frame">
            <div class="editor-toolbar"><span class="file-name"><span class="file-icon">&lt;/&gt;</span> snippet.<span id="file-ext">js</span></span><span class="editor-hint">STATIC ANALYSIS <span class="hint-sep">·</span> 不執行程式碼</span></div>
            <div class="editor-content">
              <div class="line-gutter" id="line-gutter" aria-hidden="true"></div>
              <div class="code-area">
                <div class="code-back" id="code-back" aria-hidden="true"></div>
                <textarea id="source-code" spellcheck="false" autocapitalize="off" autocomplete="off" autocorrect="off" aria-label="要檢查的程式碼" placeholder="// 在此貼上程式碼片段…\n// 或按「載入範例」查看分析器的檢查方式" wrap="off"></textarea>
              </div>
            </div>
            <div class="editor-status"><span><i class="status-dot"></i> 就緒</span><span id="line-count">0 行</span></div>
          </div>
          <div class="scan-row"><div class="scan-note"><span class="lock-icon">⌑</span><span>片段不會上傳或儲存</span></div><button class="scan-button" id="scan-btn" type="button"><span class="scan-glyph">⌕</span> 開始安全檢查 <span class="button-arrow">→</span></button></div>
        </article>

        <aside class="panel findings-panel" aria-live="polite">
          <div class="panel-head findings-head"><div class="panel-title"><span class="step-number">02</span><div><h2>程式分析</h2><p id="result-subtitle">等待程式碼分析</p></div></div><div class="panel-actions"><div class="view-tabs" role="tablist" aria-label="分析檢視"><button class="view-tab active" id="findings-tab" type="button" role="tab" aria-selected="true">風險</button><button class="view-tab" id="ast-tab" type="button" role="tab" aria-selected="false">AST 樹</button></div><button class="icon-button" id="export-btn" type="button" title="複製檢查摘要" aria-label="複製檢查摘要" disabled>↗</button></div></div>
          <div id="results" class="results-body"><div class="empty-state"><div class="empty-art"><span class="empty-ring ring-a"></span><span class="empty-ring ring-b"></span><span class="empty-shield"><svg viewBox="0 0 48 48" fill="none"><path d="M24 6 38 11v10c0 9-6 15-14 19C16 36 10 30 10 21V11l14-5Z" stroke="currentColor" stroke-width="1.5"/><path d="M19 24.5 22.5 28l7-8" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg></span></div><b>準備好開始檢查</b><p>貼上你的程式碼，SQLPuff 會在此整理可疑風險與修正方向。</p><span class="empty-caption">NO CODE LEAVES YOUR BROWSER</span></div></div>
        </aside>
      </section>

      <section id="how-it-works" class="below-grid">
        <div class="how-card"><span class="how-icon icon-rules">01</span><div><b>靜態規則分析</b><p>尋找查詢字串拼接、未參數化輸入與常見資料庫安全風險。</p></div></div>
        <div class="how-card"><span class="how-icon icon-pin">⌖</span><div><b>精準定位問題</b><p>依嚴重度與信心排序，點選發現即可跳至程式碼行。</p></div></div>
        <div class="how-card"><span class="how-icon icon-fix">↗</span><div><b>帶著修補建議離開</b><p>查看參數化查詢範例，複製建議片段作為修正起點。</p></div></div>
      </section>

      <section class="notice"><span class="notice-icon">i</span><p><b>請將結果視為提示，而非安全保證。</b> SQLPuff 以瀏覽器端啟發式規則比對貼上的程式碼；可能出現誤報或漏報，請在你有權檢查的程式碼上使用，並搭配人工審查與正式安全測試。程式碼不會送至 SQLPuff 分析伺服器，也不會對目標網站或資料庫發送探測請求；託管平台的服務資料另依平台政策處理。</p><span class="notice-code">LOCAL CODE / NO PROBES</span></section>
    </main>
    <footer><span>SQLPuff <span class="footer-dot">●</span> SECURITY TOOLKIT</span><span>Built for safer queries. <span class="footer-heart">✳</span></span></footer>
    <div id="toast" class="toast" role="status" aria-live="polite"></div>
  </div>
`;

const textarea = document.querySelector<HTMLTextAreaElement>('#source-code')!;
const gutter = document.querySelector<HTMLDivElement>('#line-gutter')!;
const codeBack = document.querySelector<HTMLDivElement>('#code-back')!;
const results = document.querySelector<HTMLDivElement>('#results')!;
const scanButton = document.querySelector<HTMLButtonElement>('#scan-btn')!;
const exportButton = document.querySelector<HTMLButtonElement>('#export-btn')!;
const languageSelect = document.querySelector<HTMLSelectElement>('#language')!;
const frameworkSelect = document.querySelector<HTMLSelectElement>('#framework')!;
const dialectSelect = document.querySelector<HTMLSelectElement>('#dialect')!;
const lineCount = document.querySelector<HTMLSpanElement>('#line-count')!;
const toast = document.querySelector<HTMLDivElement>('#toast')!;
let findings: Finding[] = [];
let activeFilter: 'all' | Severity = 'all';
let activeView: 'findings' | 'ast' = 'findings';
let astAnalysis: AstAnalysis | null = null;
let astRequestId = 0;
let sqlAstExampleLoaded = false;
let toastTimer = 0;

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char] ?? char);
}

function options(): ScanOptions {
  return { language: languageSelect.value, framework: frameworkSelect.value, dialect: dialectSelect.value };
}

function updateFileExtension(): void {
  const extension: Record<string, string> = { JavaScript: 'js', Python: 'py', PHP: 'php', Java: 'java', SQL: 'sql' };
  document.querySelector('#file-ext')!.textContent = extension[languageSelect.value] ?? 'txt';
}

function updateEditor(): void {
  const lines = textarea.value.split('\n');
  const marked = new Set(findings.map((finding) => finding.line));
  gutter.innerHTML = lines.map((_, i) => `<div class="gutter-line ${marked.has(i + 1) ? 'marked' : ''}"><span>${i + 1}</span>${marked.has(i + 1) ? '<i></i>' : ''}</div>`).join('');
  codeBack.innerHTML = `<pre>${lines.map((line, i) => `<div class="code-row ${marked.has(i + 1) ? 'issue-line' : ''}"><span>${escapeHtml(line) || ' '}</span></div>`).join('')}</pre>`;
  gutter.style.transform = `translateY(-${textarea.scrollTop}px)`;
  codeBack.style.transform = `translate(${-textarea.scrollLeft}px, ${-textarea.scrollTop}px)`;
  lineCount.textContent = `${lines.length} 行`;
}

function severityLabel(severity: Severity): string {
  return ({ critical: '嚴重', high: '高', medium: '中', low: '低' })[severity];
}

function renderAstNode(node: AstNode, depth = 0): string {
  const heading = `<span class="ast-type">${escapeHtml(node.type)}</span><span class="ast-preview">${escapeHtml(node.preview || '(無文字片段)')}</span>`;
  const location = node.line !== undefined && node.column !== undefined ? `<button class="ast-jump" type="button" data-ast-line="${node.line}">L${node.line}:C${node.column} ↗</button>` : '';
  if (!node.children.length) return `<div class="ast-leaf">${heading}${location}</div>`;
  return `<details class="ast-node" ${depth < 1 ? 'open' : ''}><summary>${heading}<span class="ast-child-count">${node.children.length}</span></summary><div class="ast-node-body">${location}<div class="ast-children">${node.children.map((child) => renderAstNode(child, depth + 1)).join('')}</div></div></details>`;
}

async function renderAstView(): Promise<void> {
  if (!textarea.value.trim()) {
    results.innerHTML = '<div class="ast-state"><span class="ast-state-mark">AST</span><b>尚無程式碼可解析</b><p>貼上 JavaScript 或 SQL 程式碼後切換至 AST 樹，即可查看語法節點。</p></div>';
    return;
  }
  let analysis = astAnalysis;
  if (!analysis) {
    const requestId = ++astRequestId;
    const source = textarea.value;
    const language = languageSelect.value;
    const dialect = dialectSelect.value;
    results.innerHTML = '<div class="ast-state"><span class="ast-state-mark">AST</span><b>正在建立語法樹</b><p>解析器於本機載入中，程式碼不會上傳。</p></div>';
    analysis = await parseSourceAst(source, language, dialect);
    if (requestId !== astRequestId || activeView !== 'ast' || source !== textarea.value || language !== languageSelect.value || dialect !== dialectSelect.value) return;
    astAnalysis = analysis;
  }
  if (analysis.status === 'unsupported') {
    results.innerHTML = `<div class="ast-state"><span class="ast-state-mark">AST</span><b>此語言尚未提供 AST 解析</b><p>${escapeHtml(analysis.message)}</p></div>`;
    return;
  }
  if (analysis.status === 'error') {
    const where = analysis.line ? `第 ${analysis.line} 行${analysis.column ? `、第 ${analysis.column} 欄` : ''}` : '';
    results.innerHTML = `<div class="ast-state ast-error"><span class="ast-state-mark">!</span><b>${escapeHtml(languageSelect.value)} 語法解析失敗</b><p>${escapeHtml(analysis.message)} ${where}</p><small>請確認程式碼符合所選語言與方言；語法樹解析與安全規則掃描相互獨立。</small></div>`;
    return;
  }

  const astTitle = languageSelect.value === 'SQL' ? `SQL AST · ${dialectSelect.value}` : 'JavaScript AST · Acorn';
  const exampleNotice = sqlAstExampleLoaded
    ? `<div class="ast-example-note"><b>示例風險 · 第 10 行</b><span><code>OR '1' = '1'</code> 是恆真條件。AST 只描述語法結構，不能單獨證明 SQL 注入；若此值源自不可信輸入的字串拼接，請改用參數化查詢。</span></div>`
    : '';
  results.innerHTML = `<div class="ast-toolbar"><div><b>${escapeHtml(astTitle)}</b><span>本機解析 · 不上傳程式碼</span></div><span class="ast-count">${analysis.nodeCount} 節點</span></div>${exampleNotice}${analysis.truncated ? '<div class="ast-truncated">程式碼較大，樹已限制顯示部分節點。</div>' : ''}<div class="ast-tree">${renderAstNode(analysis.root)}</div><div class="result-footnote"><span>ⓘ</span> AST 描述語法結構，不代表程式碼安全；有來源位置的節點可跳回編輯器。</div>`;
  results.querySelectorAll<HTMLButtonElement>('[data-ast-line]').forEach((button) => button.addEventListener('click', () => jumpToLine(Number(button.dataset.astLine))));
}

function renderResults(): void {
  if (activeView !== 'ast') astRequestId++;
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  findings.forEach((finding) => counts[finding.severity]++);
  const subtitle = document.querySelector<HTMLParagraphElement>('#result-subtitle')!;
  subtitle.textContent = activeView === 'ast' ? `${languageSelect.value} AST 語法樹` : findings.length ? `找到 ${findings.length} 個值得檢視的項目` : '規則檢查完成';
  document.querySelector<HTMLButtonElement>('#findings-tab')!.setAttribute('aria-selected', String(activeView === 'findings'));
  document.querySelector<HTMLButtonElement>('#findings-tab')!.classList.toggle('active', activeView === 'findings');
  document.querySelector<HTMLButtonElement>('#ast-tab')!.setAttribute('aria-selected', String(activeView === 'ast'));
  document.querySelector<HTMLButtonElement>('#ast-tab')!.classList.toggle('active', activeView === 'ast');
  exportButton.disabled = findings.length === 0;
  updateEditor();

  if (activeView === 'ast') {
    void renderAstView();
    return;
  }

  if (!findings.length) {
    results.innerHTML = `<div class="clean-state"><div class="clean-mark"><svg viewBox="0 0 48 48" fill="none"><path d="M24 6 38 11v10c0 9-6 15-14 19C16 36 10 30 10 21V11l14-5Z" stroke="currentColor" stroke-width="1.5"/><path d="M19 24.5 22.5 28l7-8" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg></div><b>目前沒有符合規則的發現</b><p>這不代表程式碼已被證明安全。啟發式規則可能漏掉複雜資料流、執行期行為或其他弱點。</p><span>仍建議進行人工審查與測試</span></div>`;
    return;
  }

  const filterButtons = [
    { key: 'all', label: '全部', count: findings.length },
    { key: 'high', label: '高', count: counts.critical + counts.high },
    { key: 'medium', label: '中', count: counts.medium },
    { key: 'low', label: '低', count: counts.low },
  ];
  const filtered = findings.filter((finding) => activeFilter === 'all' || (activeFilter === 'high' ? finding.severity === 'high' || finding.severity === 'critical' : finding.severity === activeFilter));
  results.innerHTML = `<div class="summary-strip"><div><strong>${findings.length.toString().padStart(2, '0')}</strong><span>個發現</span></div><div class="summary-breakdown">${counts.high + counts.critical ? `<span class="count-high">${counts.high + counts.critical} 高</span>` : ''}${counts.medium ? `<span class="count-medium">${counts.medium} 中</span>` : ''}${counts.low ? `<span class="count-low">${counts.low} 低</span>` : ''}</div></div>
    <div class="filter-row">${filterButtons.map((item) => `<button type="button" class="filter-chip ${activeFilter === item.key ? 'selected' : ''}" data-filter="${item.key}">${item.label}<span>${item.count}</span></button>`).join('')}</div>
    <div class="finding-list">${filtered.length ? filtered.map((finding) => `<article class="finding-card ${finding.severity}" id="finding-${finding.id}"><div class="finding-top"><span class="severity-pill ${finding.severity}"><i></i>${severityLabel(finding.severity)}風險</span><span class="confidence">信心 ${finding.confidence}</span><span class="rule-id">${finding.ruleId}</span></div><h3>${escapeHtml(finding.title)}</h3><div class="finding-meta"><span>${escapeHtml(finding.category)}</span><button class="line-link" type="button" data-line="${finding.line}">第 ${finding.line} 行 <span>↗</span></button></div><p class="finding-explanation">${escapeHtml(finding.explanation)}</p><div class="snippet"><div class="snippet-top"><span>檢查位置</span><span>LINE ${finding.line}</span></div><code>${escapeHtml(finding.snippet)}</code></div><details class="recommendation"><summary><span class="recommend-icon">↳</span> 修正建議 <span class="details-arrow">＋</span></summary><div class="recommend-content"><p>${escapeHtml(finding.recommendation)}</p><div class="fix-block"><div class="fix-top"><span>安全範例</span><button type="button" class="copy-fix" data-fix="${finding.id}">複製片段</button></div><pre>${escapeHtml(finding.fixCode)}</pre></div></div></details></article>`).join('') : '<div class="filter-empty">此嚴重度目前沒有發現。</div>'}</div><div class="result-footnote"><span>ⓘ</span> 自動化靜態檢查僅供參考，結果需由開發者驗證。</div>`;

  results.querySelectorAll<HTMLButtonElement>('[data-filter]').forEach((button) => button.addEventListener('click', () => {
    const key = button.dataset.filter ?? 'all';
    activeFilter = key === 'all' || key === 'high' || key === 'medium' || key === 'low' ? key : 'all';
    renderResults();
  }));
  results.querySelectorAll<HTMLButtonElement>('[data-line]').forEach((button) => button.addEventListener('click', () => jumpToLine(Number(button.dataset.line))));
  results.querySelectorAll<HTMLButtonElement>('[data-fix]').forEach((button) => button.addEventListener('click', () => {
    const finding = findings.find((item) => item.id === button.dataset.fix);
    if (finding) void copyText(finding.fixCode, '修補範例已複製');
  }));
}

function jumpToLine(line: number): void {
  const lineHeight = 25;
  textarea.focus();
  textarea.setSelectionRange(textarea.value.split('\n').slice(0, line - 1).join('\n').length + (line > 1 ? 1 : 0), textarea.value.split('\n').slice(0, line - 1).join('\n').length + (line > 1 ? 1 : 0));
  textarea.scrollTop = Math.max(0, (line - 1) * lineHeight - 90);
  updateEditor();
  gutter.querySelectorAll('.gutter-line').forEach((el, index) => el.classList.toggle('active-line', index + 1 === line));
}

function showToast(message: string): void {
  toast.textContent = message;
  toast.classList.add('visible');
  window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => toast.classList.remove('visible'), 2200);
}

async function copyText(text: string, message: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    showToast(message);
  } catch {
    const temporary = document.createElement('textarea');
    temporary.value = text;
    temporary.style.position = 'fixed';
    temporary.style.opacity = '0';
    document.body.append(temporary);
    temporary.select();
    document.execCommand('copy');
    temporary.remove();
    showToast(message);
  }
}

function doScan(): void {
  if (!textarea.value.trim()) {
    showToast('請先貼上程式碼，再開始檢查');
    textarea.focus();
    return;
  }
  findings = analyzeCode(textarea.value, options());
  astAnalysis = null;
  activeFilter = 'all';
  activeView = 'findings';
  document.querySelector('#results')?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  renderResults();
}

textarea.addEventListener('input', () => {
  findings = [];
  astAnalysis = null;
  sqlAstExampleLoaded = false;
  astRequestId++;
  activeView = 'findings';
  document.querySelector<HTMLParagraphElement>('#result-subtitle')!.textContent = '程式碼已變更，請重新執行檢查';
  document.querySelector<HTMLButtonElement>('#findings-tab')!.setAttribute('aria-selected', 'true');
  document.querySelector<HTMLButtonElement>('#findings-tab')!.classList.add('active');
  document.querySelector<HTMLButtonElement>('#ast-tab')!.setAttribute('aria-selected', 'false');
  document.querySelector<HTMLButtonElement>('#ast-tab')!.classList.remove('active');
  results.innerHTML = '<div class="stale-state"><span>↻</span><p>程式碼已更新。重新執行檢查以取得最新結果。</p></div>';
  exportButton.disabled = true;
  updateEditor();
});
textarea.addEventListener('scroll', updateEditor);
languageSelect.addEventListener('change', () => {
  updateFileExtension();
  astAnalysis = null;
  sqlAstExampleLoaded = false;
  if (activeView === 'ast') renderResults();
});
dialectSelect.addEventListener('change', () => {
  astAnalysis = null;
  sqlAstExampleLoaded = false;
  if (activeView === 'ast') renderResults();
});
scanButton.addEventListener('click', doScan);
document.querySelector<HTMLButtonElement>('#findings-tab')!.addEventListener('click', () => {
  activeView = 'findings';
  renderResults();
});
document.querySelector<HTMLButtonElement>('#ast-tab')!.addEventListener('click', () => {
  activeView = 'ast';
  astAnalysis = null;
  renderResults();
});
document.querySelector<HTMLButtonElement>('#sample-btn')!.addEventListener('click', () => {
  textarea.value = sample;
  languageSelect.value = 'JavaScript';
  updateFileExtension();
  findings = [];
  astAnalysis = null;
  sqlAstExampleLoaded = false;
  activeView = 'findings';
  results.innerHTML = '<div class="stale-state"><span>↻</span><p>範例已載入。開始檢查以檢視結果。</p></div>';
  document.querySelector<HTMLParagraphElement>('#result-subtitle')!.textContent = '範例程式碼已載入';
  document.querySelector<HTMLButtonElement>('#findings-tab')!.setAttribute('aria-selected', 'true');
  document.querySelector<HTMLButtonElement>('#findings-tab')!.classList.add('active');
  document.querySelector<HTMLButtonElement>('#ast-tab')!.setAttribute('aria-selected', 'false');
  document.querySelector<HTMLButtonElement>('#ast-tab')!.classList.remove('active');
  exportButton.disabled = true;
  updateEditor();
});
document.querySelector<HTMLButtonElement>('#sql-sample-btn')!.addEventListener('click', () => {
  textarea.value = sqlAstSample;
  languageSelect.value = 'SQL';
  frameworkSelect.value = '一般程式碼';
  dialectSelect.value = 'PostgreSQL';
  updateFileExtension();
  findings = [];
  astAnalysis = null;
  astRequestId++;
  sqlAstExampleLoaded = true;
  activeFilter = 'all';
  activeView = 'ast';
  document.querySelector('#results')?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  renderResults();
  showToast('PostgreSQL SQL AST 範例已載入');
});
document.querySelector<HTMLButtonElement>('#clear-btn')!.addEventListener('click', () => {
  textarea.value = '';
  findings = [];
  astAnalysis = null;
  sqlAstExampleLoaded = false;
  activeFilter = 'all';
  activeView = 'findings';
  document.querySelector<HTMLParagraphElement>('#result-subtitle')!.textContent = '等待程式碼分析';
  document.querySelector<HTMLButtonElement>('#findings-tab')!.setAttribute('aria-selected', 'true');
  document.querySelector<HTMLButtonElement>('#findings-tab')!.classList.add('active');
  document.querySelector<HTMLButtonElement>('#ast-tab')!.setAttribute('aria-selected', 'false');
  document.querySelector<HTMLButtonElement>('#ast-tab')!.classList.remove('active');
  results.innerHTML = '<div class="empty-state"><div class="empty-art"><span class="empty-ring ring-a"></span><span class="empty-ring ring-b"></span><span class="empty-shield">⌕</span></div><b>準備好開始檢查</b><p>貼上你的程式碼，SQLPuff 會在此整理可疑風險與修正方向。</p><span class="empty-caption">NO CODE LEAVES YOUR BROWSER</span></div>';
  exportButton.disabled = true;
  updateEditor();
});
exportButton.addEventListener('click', () => {
  const text = findings.map((finding) => `[${severityLabel(finding.severity)}] ${finding.title} — 第 ${finding.line} 行\n${finding.recommendation}`).join('\n\n');
  if (text) void copyText(`SQLPuff 檢查摘要\n${text}\n\n注意：靜態規則分析不構成安全保證。`, '檢查摘要已複製');
});

updateFileExtension();
updateEditor();
