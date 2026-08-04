/**
 * Prompt-driven Dashboard Builder (rule-based — NOT model inference).
 *
 * NAMING HONESTY. This is called the "AI Dashboard Service" and is reached
 * through /api/ai-dashboards, but it performs NO model inference of any kind.
 * It extracts intent from the prompt with keyword matching (parseIntent), picks
 * widgets from a static catalogue, and lays them out deterministically. It even
 * imported `callAIForAnalysis` — a symbol it never called — which made the file
 * read as though a model were involved.
 *
 * The FUNCTIONALITY is real and useful; only the claim was false. The dead
 * import is gone, the result now reports generatedBy:"rule-based" so a caller
 * can tell, and `tokensUsed: 0` means "no model was invoked" rather than
 * "inference was free".
 *
 * Route paths are unchanged so existing clients keep working.
 *
 * #StumpIndustriesLLC;)
 */

interface DashboardIntent {
  purpose: string;
  focus: string[];
  timeframe: string;
  dataTypes: string[];
  rawPrompt: string;
}

interface WidgetSpec {
  type: string;
  title: string;
  dataSource: string;
  position: { x: number; y: number; w: number; h: number };
  config: Record<string, any>;
}

interface OptimizedLayout {
  widgets: WidgetSpec[];
  totalHeight: number;
  efficiency: number;
}

interface AiDashboardResult {
  success: boolean;
  dashboard?: {
    id?: string;
    name: string;
    description: string;
    tags: string[];
  };
  widgets?: WidgetSpec[];
  reasoning?: string;
  dataSourcesUsed?: string[];
  /** "rule-based" — this service performs no model inference. */
  generatedBy?: string;
  modelInvoked?: boolean;
  tokensUsed?: number;
  executionTime?: number;
  cacheHit?: boolean;
  warnings?: string[];
  suggestions?: string[];
  errors?: string[];
}

function parseIntent(prompt: string): { intent: DashboardIntent } {
  const lower = prompt.toLowerCase();
  const focus: string[] = [];
  const dataTypes: string[] = [];

  if (lower.includes('threat') || lower.includes('attack')) { focus.push('threats'); dataTypes.push('alerts'); }
  if (lower.includes('log') || lower.includes('event')) { focus.push('logs'); dataTypes.push('security_logs'); }
  if (lower.includes('network') || lower.includes('traffic')) { focus.push('network'); dataTypes.push('network'); }
  if (lower.includes('user') || lower.includes('ueba')) { focus.push('user_behavior'); dataTypes.push('users'); }
  if (lower.includes('compliance') || lower.includes('audit')) { focus.push('compliance'); dataTypes.push('audit'); }
  if (lower.includes('incident') || lower.includes('offense')) { focus.push('incidents'); dataTypes.push('offenses'); }
  if (focus.length === 0) { focus.push('overview'); dataTypes.push('alerts', 'security_logs'); }

  const timeframe = lower.includes('week') ? '7d' : lower.includes('month') ? '30d' : lower.includes('hour') ? '1h' : '24h';
  const purpose = prompt.substring(0, 100);

  return { intent: { purpose, focus, timeframe, dataTypes, rawPrompt: prompt } };
}

async function buildDataCatalog(tenantId: string): Promise<Record<string, any>> {
  return {
    alerts: { available: true, fields: ['severity', 'status', 'createdAt', 'title'] },
    security_logs: { available: true, fields: ['level', 'message', 'timestamp', 'source'] },
    offenses: { available: true, fields: ['severity', 'status', 'createdAt', 'title'] },
    network: { available: true, fields: ['sourceIp', 'destinationIp', 'protocol', 'bytes'] },
  };
}

function selectWidgets(intent: DashboardIntent, dataCatalog: Record<string, any>): WidgetSpec[] {
  const widgets: WidgetSpec[] = [];
  // Width-aware placement on a 12-column grid. The prior version derived x/y
  // from the widget index assuming every cell was 6 wide × 4 tall, so a
  // full-width (w=12) widget was placed at x=6 — overlapping the previous
  // widget and overflowing past column 12. Advance a cursor by the actual
  // width and wrap to the next row (by the tallest widget in the row).
  let curX = 0, curY = 0, rowH = 0;

  const addWidget = (type: string, title: string, dataSource: string, w = 6, h = 4) => {
    if (curX + w > 12) { curX = 0; curY += rowH; rowH = 0; }
    widgets.push({ type, title, dataSource, position: { x: curX, y: curY, w, h }, config: {} });
    curX += w;
    rowH = Math.max(rowH, h);
  };

  if (intent.focus.includes('overview') || intent.focus.includes('threats')) {
    addWidget('stat', 'Total Alerts', 'alerts');
    addWidget('stat', 'Critical Alerts', 'alerts');
  }
  if (intent.focus.includes('logs') || intent.focus.includes('overview')) {
    addWidget('chart', 'Log Volume Over Time', 'security_logs', 12, 4);
    addWidget('table', 'Recent Security Events', 'security_logs', 12, 6);
  }
  if (intent.focus.includes('threats') || intent.focus.includes('incidents')) {
    addWidget('table', 'Open Incidents', 'offenses', 12, 6);
    addWidget('pie', 'Alert Severity Distribution', 'alerts');
  }
  if (intent.focus.includes('network')) {
    // parseIntent emits a 'network' focus (and the data catalog has a network
    // entry), but selectWidgets had no matching branch — so a "network"/"traffic"
    // prompt produced zero network widgets and fell through to the generic
    // fallback, while the name/tags/dataSourcesUsed still claimed "network".
    addWidget('chart', 'Network Traffic Over Time', 'network', 12, 4);
    addWidget('table', 'Top Talkers', 'network', 12, 6);
  }
  if (intent.focus.includes('user_behavior')) {
    addWidget('table', 'User Activity Anomalies', 'ueba', 12, 6);
  }
  if (intent.focus.includes('compliance')) {
    addWidget('stat', 'Compliance Score', 'compliance');
    addWidget('table', 'Audit Events', 'security_audit_events', 12, 6);
  }

  if (widgets.length === 0) {
    addWidget('stat', 'Total Alerts', 'alerts');
    addWidget('stat', 'Open Incidents', 'offenses');
    addWidget('chart', 'Events Over Time', 'security_logs', 12, 4);
    addWidget('table', 'Recent Alerts', 'alerts', 12, 6);
  }

  return widgets;
}

function optimizeLayout(widgets: WidgetSpec[]): OptimizedLayout {
  let maxY = 0;
  for (const w of widgets) {
    const bottom = w.position.y + w.position.h;
    if (bottom > maxY) maxY = bottom;
  }
  return { widgets, totalHeight: maxY, efficiency: Math.min(1, widgets.length / 8) };
}

function generateDashboardName(intent: DashboardIntent): string {
  const focus = intent.focus[0] || 'overview';
  const names: Record<string, string> = {
    threats: 'Threat Detection Dashboard',
    logs: 'Log Analytics Dashboard',
    network: 'Network Monitoring Dashboard',
    user_behavior: 'User Behavior Analytics Dashboard',
    compliance: 'Compliance Overview Dashboard',
    incidents: 'Incident Response Dashboard',
    overview: 'Security Overview Dashboard',
  };
  return names[focus] || 'Custom Security Dashboard';
}

function generateDashboardDescription(intent: DashboardIntent, _catalog: Record<string, any>): string {
  return `Dashboard focused on ${intent.focus.join(', ')} for the last ${intent.timeframe}. Generated from: "${intent.purpose.substring(0, 80)}"`;
}

function generateTags(intent: DashboardIntent): string[] {
  // Was 'ai-generated'. Nothing here is generated by a model, and the tag is
  // shown on the dashboard itself, so it asserted the claim to the end user.
  return ['auto-generated', ...intent.focus, intent.timeframe];
}

async function generatePreview(prompt: string, _userId: string, tenantId: string): Promise<AiDashboardResult> {
  try {
    const { intent } = parseIntent(prompt);
    const dataCatalog = await buildDataCatalog(tenantId);
    const widgets = selectWidgets(intent, dataCatalog);
    const layout = optimizeLayout(widgets);
    const name = generateDashboardName(intent);
    const description = generateDashboardDescription(intent, dataCatalog);
    const tags = generateTags(intent);

    return {
      success: true,
      dashboard: { name, description, tags },
      widgets: layout.widgets,
      reasoning: `Selected ${widgets.length} widgets by keyword-matching the prompt against the available data catalogue (focus areas: ${intent.focus.join(', ') || 'none detected'}). No language model was used.`,
      dataSourcesUsed: intent.dataTypes,
      // Deterministic keyword matching, not inference — say so explicitly so no
      // consumer reports this to a user as an AI-generated result.
      generatedBy: "rule-based",
      modelInvoked: false,
      tokensUsed: 0,
      executionTime: 0,
      cacheHit: false,
    };
  } catch (err: any) {
    return { success: false, errors: [err?.message || 'Generation failed'] };
  }
}

async function generateDashboard(prompt: string, userId: string, tenantId: string, _dashboardId?: string): Promise<AiDashboardResult> {
  return generatePreview(prompt, userId, tenantId);
}

export const aiDashboardService = {
  parseIntent,
  buildDataCatalog,
  selectWidgets,
  optimizeLayout,
  generateDashboardName,
  generateDashboardDescription,
  generateTags,
  generatePreview,
  generateDashboard,
};
