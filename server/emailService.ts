import { MailService } from '@sendgrid/mail';
import { createChildLogger } from "./logger";
const emailLog = createChildLogger("email");
import type { AiInsight, Tenant } from '@shared/schema';

// Escape HTML special characters to prevent XSS in email templates
function escapeHtml(str: string | null | undefined): string {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#x27;');
}

if (!process.env.SENDGRID_API_KEY) {
  emailLog.info("SENDGRID_API_KEY not set — email notifications disabled (set to enable).");
}

const mailService = new MailService();
if (process.env.SENDGRID_API_KEY) {
  mailService.setApiKey(process.env.SENDGRID_API_KEY);
}

/** Whether outbound email can be sent at all (SendGrid configured). The setup
 *  wizard's invite step asks this before promising to email anyone. */
export function isEmailConfigured(): boolean {
  return !!process.env.SENDGRID_API_KEY;
}

/**
 * Team invitation from the setup wizard: a login URL and a one-time temporary
 * password. Returns false when email is not configured, in which case the
 * caller hands the password to the administrator instead (and says so).
 */
export async function sendInviteEmail(opts: {
  to: string; firstName?: string | null; invitedBy?: string | null; loginUrl: string; temporaryPassword: string; organisation?: string | null;
}): Promise<boolean> {
  if (!process.env.SENDGRID_API_KEY) return false;
  const who = escapeHtml(opts.firstName || opts.to);
  const org = opts.organisation ? escapeHtml(opts.organisation) : "ExSIEM";
  const by = opts.invitedBy ? ` by ${escapeHtml(opts.invitedBy)}` : "";
  const text = `You have been invited${opts.invitedBy ? ` by ${opts.invitedBy}` : ""} to ${opts.organisation ?? "ExSIEM"}.\n\nSign in: ${opts.loginUrl}\nEmail: ${opts.to}\nTemporary password: ${opts.temporaryPassword}\n\nChange this password after your first sign-in, and enable multi-factor authentication under your profile.`;
  const html = `<p>Hello ${who},</p><p>You have been invited${by} to <strong>${org}</strong>.</p>
<p><a href="${escapeHtml(opts.loginUrl)}">Sign in</a> with <code>${escapeHtml(opts.to)}</code> and the temporary password below, then change it and enable multi-factor authentication under your profile.</p>
<p><code style="font-size:1.1em">${escapeHtml(opts.temporaryPassword)}</code></p>`;
  try {
    await mailService.send({
      to: opts.to,
      from: process.env.EMAIL_FROM || 'alerts@exsiem.io',
      subject: `You have been invited to ${opts.organisation ?? "ExSIEM"}`,
      text,
      html,
    });
    emailLog.info(`Invite email sent to ${opts.to}`);
    return true;
  } catch (e: any) {
    emailLog.error(`Invite email to ${opts.to} failed: ${e?.message ?? String(e)}`);
    return false;
  }
}

export async function sendThreatAlertEmail(
  tenant: Tenant,
  insights: AiInsight[]
): Promise<boolean> {
  if (!process.env.SENDGRID_API_KEY) {
    emailLog.info(`Email notifications disabled - would have sent ${insights.length} threat alerts to ${tenant.contactEmail}`);
    return false;
  }

  if (!tenant.emailEnabled) {
    emailLog.info(`Email notifications disabled for tenant ${tenant.name}`);
    return false;
  }

  try {
    // Single pass over insights — was 4 filter() partitions + 2 reduce()
    // sums = 6 traversals of the same array. Collapse to one for-loop.
    const criticalInsights: typeof insights = [];
    const highInsights: typeof insights = [];
    const mediumInsights: typeof insights = [];
    const lowInsights: typeof insights = [];
    let totalThreatScore = 0;
    let totalIOCs = 0;
    for (const insight of insights) {
      switch (insight.severity) {
        case 'critical': criticalInsights.push(insight); break;
        case 'high':     highInsights.push(insight);     break;
        case 'medium':   mediumInsights.push(insight);   break;
        case 'low':      lowInsights.push(insight);      break;
      }
      totalThreatScore += parseFloat(insight.threatScore || '0');
      totalIOCs += insight.iocCount || 0;
    }
    const avgThreatScore = insights.length > 0 ? (totalThreatScore / insights.length).toFixed(1) : '0';

    const html = `
      <!DOCTYPE html>
      <html>
      <head>
        <meta charset="utf-8">
        <title>ExSIEM - Threat Alert</title>
        <style>
          body { font-family: Arial, sans-serif; line-height: 1.6; color: #333; }
          .container { max-width: 600px; margin: 0 auto; padding: 20px; }
          .header { background: #dc2626; color: white; padding: 20px; text-align: center; border-radius: 8px 8px 0 0; }
          .content { background: #f9fafb; padding: 20px; border: 1px solid #e5e7eb; }
          .footer { background: #374151; color: white; padding: 15px; text-align: center; border-radius: 0 0 8px 8px; }
          .metric { display: inline-block; margin: 10px 15px; text-align: center; }
          .metric-value { font-size: 24px; font-weight: bold; color: #dc2626; }
          .metric-label { font-size: 12px; color: #6b7280; text-transform: uppercase; }
          .severity-critical { background: #fef2f2; border-left: 4px solid #dc2626; padding: 10px; margin: 5px 0; }
          .severity-high { background: #fff7ed; border-left: 4px solid #ea580c; padding: 10px; margin: 5px 0; }
          .severity-medium { background: #fefce8; border-left: 4px solid #ca8a04; padding: 10px; margin: 5px 0; }
          .severity-low { background: #eff6ff; border-left: 4px solid #2563eb; padding: 10px; margin: 5px 0; }
          .insight-title { font-weight: bold; color: #111827; }
          .insight-desc { color: #4b5563; margin-top: 5px; }
          .insight-meta { font-size: 12px; color: #6b7280; margin-top: 10px; }
        </style>
      </head>
      <body>
        <div class="container">
          <div class="header">
            <h1>🛡️ ExSIEM</h1>
            <h2>Security Threat Alert - ${escapeHtml(tenant.name)}</h2>
          </div>
          
          <div class="content">
            <h3>Threat Summary</h3>
            <div style="text-align: center; margin: 20px 0;">
              <div class="metric">
                <div class="metric-value">${insights.length}</div>
                <div class="metric-label">New Threats</div>
              </div>
              <div class="metric">
                <div class="metric-value">${avgThreatScore}</div>
                <div class="metric-label">Avg Threat Score</div>
              </div>
              <div class="metric">
                <div class="metric-value">${totalIOCs}</div>
                <div class="metric-label">IOCs Detected</div>
              </div>
            </div>

            <h3>Threat Breakdown</h3>
            <p>
              🔴 Critical: ${criticalInsights.length} threats<br>
              🟠 High: ${highInsights.length} threats<br>
              🟡 Medium: ${mediumInsights.length} threats<br>
              🔵 Low: ${lowInsights.length} threats
            </p>

            <h3>Recent Security Insights</h3>
            ${insights.slice(0, 10).map(insight => {
              const VALID_SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
              const severityClass = VALID_SEVERITIES.includes(String(insight.severity).toLowerCase())
                ? String(insight.severity).toLowerCase() : 'unknown';
              return `
              <div class="severity-${severityClass}">
                <div class="insight-title">${escapeHtml(insight.title)}</div>
                <div class="insight-desc">${escapeHtml(insight.description)}</div>
                <div class="insight-meta">
                  Severity: ${escapeHtml(insight.severity?.toUpperCase())} |
                  Confidence: ${escapeHtml(String(insight.confidence))}% |
                  Threat Score: ${escapeHtml(insight.threatScore || 'N/A')} |
                  IOCs: ${insight.iocCount || 0} |
                  Model: ${escapeHtml(insight.aiModel)}
                  ${insight.mispTags && insight.mispTags.length > 0 ? ` | MISP: ${insight.mispTags.map(t => escapeHtml(t)).join(', ')}` : ''}
                </div>
              </div>`}).join('')}
            ${insights.length > 10 ? `<p><em>... and ${insights.length - 10} more threats detected.</em></p>` : ''}

            <h3>Recommended Actions</h3>
            <ul>
              <li>Review critical and high-severity threats immediately</li>
              <li>Investigate IOCs (Indicators of Compromise) in your environment</li>
              <li>Update security policies based on threat patterns</li>
              <li>Consider blocking identified malicious IPs and domains</li>
              <li>Review and strengthen affected system configurations</li>
            </ul>
          </div>
          
          <div class="footer">
            <p>ExSIEM - Automated Threat Detection Platform</p>
            <p style="font-size: 12px;">Alert threshold: ${escapeHtml(tenant.alertThreshold?.toUpperCase())} | Generated: ${new Date().toLocaleString()}</p>
          </div>
        </div>
      </body>
      </html>
    `;

    const text = `
ExSIEM - Security Threat Alert

Organization: ${tenant.name}
New Threats Detected: ${insights.length}
Average Threat Score: ${avgThreatScore}
IOCs Detected: ${totalIOCs}

Severity Breakdown:
- Critical: ${criticalInsights.length}
- High: ${highInsights.length}  
- Medium: ${mediumInsights.length}
- Low: ${lowInsights.length}

Recent Threats:
${insights.slice(0, 5).map(insight => `
• ${insight.title}
  Severity: ${insight.severity?.toUpperCase() ?? 'UNKNOWN'} | Confidence: ${insight.confidence}%
  ${insight.description}
`).join('\n')}

${insights.length > 5 ? `... and ${insights.length - 5} more threats detected.` : ''}

Please review these threats in your ExSIEM dashboard immediately.
    `;

    await mailService.send({
      to: tenant.contactEmail,
      from: process.env.EMAIL_FROM || 'alerts@exsiem.io', // Set EMAIL_FROM in .env for your verified sender
      subject: `🛡️ ExSIEM Alert: ${insights.length} New Security Threats Detected - ${tenant.name}`,
      text: text,
      html: html,
    });

    emailLog.info(`Threat alert email sent to ${tenant.contactEmail} for ${insights.length} threats`);
    return true;
  } catch (error) {
    emailLog.error(`Failed to send threat alert email: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    return false;
  }
}

/**
 * Notify a tenant that their monthly AI token budget crossed a threshold
 * (warning at e.g. 80%, or fully reached at 100% when AI calls pause).
 */
export async function sendBudgetAlertEmail(
  tenant: { name: string; contactEmail: string; emailEnabled?: boolean | null },
  info: { period: string; used: number; limit: number; pct: number; threshold: number }
): Promise<boolean> {
  if (!process.env.SENDGRID_API_KEY) {
    emailLog.info(`Email disabled — would alert ${tenant.contactEmail} at ${info.threshold}% AI token budget`);
    return false;
  }
  if (tenant.emailEnabled === false || !tenant.contactEmail) return false;

  const reached = info.threshold >= 100;
  const accent = reached ? "#dc2626" : "#ca8a04";
  const subject = reached
    ? `⛔ ExSIEM: AI token budget reached — ${tenant.name}`
    : `⚠️ ExSIEM: AI token budget at ${info.pct}% — ${tenant.name}`;
  const headline = reached
    ? "Monthly AI token budget reached — AI calls are paused"
    : `Monthly AI token budget at ${info.pct}%`;
  const body = reached
    ? `Your tenant has reached its monthly AI token limit for ${escapeHtml(info.period)}. AI-powered features will fall back to rule-based logic until the limit is raised or the month rolls over.`
    : `Your tenant has used ${info.pct}% of its monthly AI token limit for ${escapeHtml(info.period)}. AI calls will pause automatically when the limit is reached.`;

  const html = `
    <!DOCTYPE html><html><head><meta charset="utf-8"><title>ExSIEM Budget Alert</title></head>
    <body style="font-family: Arial, sans-serif; line-height:1.6; color:#333;">
      <div style="max-width:600px;margin:0 auto;padding:20px;">
        <div style="background:${accent};color:#fff;padding:20px;text-align:center;border-radius:8px 8px 0 0;">
          <h1 style="margin:0;">🛡️ ExSIEM</h1>
          <h2 style="margin:8px 0 0;">${escapeHtml(headline)}</h2>
        </div>
        <div style="background:#f9fafb;padding:20px;border:1px solid #e5e7eb;">
          <p>${body}</p>
          <table style="margin:16px 0;border-collapse:collapse;">
            <tr><td style="padding:4px 12px 4px 0;color:#6b7280;">Period</td><td><strong>${escapeHtml(info.period)}</strong></td></tr>
            <tr><td style="padding:4px 12px 4px 0;color:#6b7280;">Used</td><td><strong>${info.used.toLocaleString()}</strong> tokens</td></tr>
            <tr><td style="padding:4px 12px 4px 0;color:#6b7280;">Limit</td><td><strong>${info.limit.toLocaleString()}</strong> tokens</td></tr>
            <tr><td style="padding:4px 12px 4px 0;color:#6b7280;">Usage</td><td><strong style="color:${accent};">${info.pct}%</strong></td></tr>
          </table>
          <p style="font-size:13px;color:#6b7280;">Adjust the limit under AI Models → AI Task Assignments → Monthly AI Token Budget.</p>
        </div>
        <div style="background:#374151;color:#fff;padding:15px;text-align:center;border-radius:0 0 8px 8px;font-size:12px;">
          ExSIEM cost controls
        </div>
      </div>
    </body></html>`;
  const text = `${headline}\n\nPeriod: ${info.period}\nUsed: ${info.used.toLocaleString()} tokens\nLimit: ${info.limit.toLocaleString()} tokens\nUsage: ${info.pct}%\n\nAdjust the limit under AI Models → AI Task Assignments → Monthly AI Token Budget.`;

  try {
    await mailService.send({
      to: tenant.contactEmail,
      from: process.env.EMAIL_FROM || 'alerts@exsiem.io',
      subject,
      text,
      html,
    });
    emailLog.info(`AI budget alert (${info.threshold}%) sent to ${tenant.contactEmail}`);
    return true;
  } catch (error) {
    emailLog.error(`Failed to send AI budget alert email: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    return false;
  }
}

/**
 * Notify operators (superadmin/admin) of a platform maintenance alert —
 * opened, escalated, or recovered. `recipients` is a list of operator emails.
 */
export async function sendMaintenanceAlertEmail(
  recipients: string[],
  alert: { checkKey: string; status: string; title: string; message: string; kind: "opened" | "escalated" | "resolved" }
): Promise<boolean> {
  if (!process.env.SENDGRID_API_KEY) {
    emailLog.info(`Email disabled — would send maintenance alert "${alert.title}" to ${recipients.length} operator(s)`);
    return false;
  }
  if (!recipients.length) return false;

  const resolved = alert.kind === "resolved";
  const critical = alert.status === "critical";
  const accent = resolved ? "#16a34a" : critical ? "#dc2626" : "#ca8a04";
  const tag = resolved ? "Recovered" : alert.kind === "escalated" ? "Escalated" : critical ? "Critical" : "Warning";
  const icon = resolved ? "✅" : critical ? "⛔" : "⚠️";
  const subject = `${icon} ExSIEM Maintenance [${tag}]: ${alert.title}`;

  const html = `
    <!DOCTYPE html><html><head><meta charset="utf-8"><title>ExSIEM Maintenance Alert</title></head>
    <body style="font-family: Arial, sans-serif; line-height:1.6; color:#333;">
      <div style="max-width:600px;margin:0 auto;padding:20px;">
        <div style="background:${accent};color:#fff;padding:20px;text-align:center;border-radius:8px 8px 0 0;">
          <h1 style="margin:0;">🛡️ ExSIEM</h1>
          <h2 style="margin:8px 0 0;">Maintenance ${escapeHtml(tag)}</h2>
        </div>
        <div style="background:#f9fafb;padding:20px;border:1px solid #e5e7eb;">
          <p style="font-size:16px;"><strong>${escapeHtml(alert.title)}</strong></p>
          <p>${escapeHtml(alert.message)}</p>
          <table style="margin:16px 0;border-collapse:collapse;">
            <tr><td style="padding:4px 12px 4px 0;color:#6b7280;">Check</td><td><strong>${escapeHtml(alert.checkKey)}</strong></td></tr>
            <tr><td style="padding:4px 12px 4px 0;color:#6b7280;">State</td><td><strong style="color:${accent};">${escapeHtml(resolved ? "resolved" : alert.status)}</strong></td></tr>
          </table>
          <p style="font-size:13px;color:#6b7280;">View all maintenance alerts in ExSIEM under System Health.</p>
        </div>
        <div style="background:#374151;color:#fff;padding:15px;text-align:center;border-radius:0 0 8px 8px;font-size:12px;">
          ExSIEM platform health
        </div>
      </div>
    </body></html>`;
  const text = `ExSIEM Maintenance [${tag}]: ${alert.title}\n\n${alert.message}\n\nCheck: ${alert.checkKey}\nState: ${resolved ? "resolved" : alert.status}`;

  try {
    // recipients is a distribution list (operators/admins, which span tenants).
    // Passing an array as `to` makes SendGrid build ONE personalization whose
    // visible To header exposes every operator's address to all the others —
    // leaking one tenant's admin email to unrelated tenants. Put them in bcc
    // (hidden from each other) with a neutral visible To.
    const neutral = process.env.EMAIL_FROM || "alerts@exsiem.io";
    await mailService.send({
      to: neutral,
      bcc: recipients,
      from: neutral,
      subject,
      text,
      html,
    });
    emailLog.info(`Maintenance alert (${alert.kind}) emailed to ${recipients.length} operator(s)`);
    return true;
  } catch (error) {
    emailLog.error(`Failed to send maintenance alert email: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    return false;
  }
}

export async function sendWeeklyThreatReport(
  tenant: Tenant,
  weeklyStats: {
    totalThreats: number;
    criticalThreats: number;
    highThreats: number;
    averageThreatScore: number;
    topThreatCategories: string[];
    totalIOCs: number;
  }
): Promise<boolean> {
  if (!process.env.SENDGRID_API_KEY || !tenant.emailEnabled) {
    return false;
  }

  try {
    const html = `
      <!DOCTYPE html>
      <html>
      <head>
        <meta charset="utf-8">
        <title>ExSIEM - Weekly Threat Report</title>
        <style>
          body { font-family: Arial, sans-serif; line-height: 1.6; color: #333; }
          .container { max-width: 600px; margin: 0 auto; padding: 20px; }
          .header { background: #1f2937; color: white; padding: 20px; text-align: center; border-radius: 8px 8px 0 0; }
          .content { background: #f9fafb; padding: 20px; border: 1px solid #e5e7eb; }
          .footer { background: #374151; color: white; padding: 15px; text-align: center; border-radius: 0 0 8px 8px; }
          .stat-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 15px; margin: 20px 0; }
          .stat-card { background: white; padding: 15px; border-radius: 8px; text-align: center; border: 1px solid #e5e7eb; }
          .stat-value { font-size: 24px; font-weight: bold; color: #1f2937; }
          .stat-label { font-size: 12px; color: #6b7280; text-transform: uppercase; }
        </style>
      </head>
      <body>
        <div class="container">
          <div class="header">
            <h1>📊 ExSIEM</h1>
            <h2>Weekly Threat Report - ${escapeHtml(tenant.name)}</h2>
          </div>
          
          <div class="content">
            <h3>Weekly Security Summary</h3>
            <div class="stat-grid">
              <div class="stat-card">
                <div class="stat-value">${weeklyStats.totalThreats}</div>
                <div class="stat-label">Total Threats</div>
              </div>
              <div class="stat-card">
                <div class="stat-value">${weeklyStats.criticalThreats}</div>
                <div class="stat-label">Critical Threats</div>
              </div>
              <div class="stat-card">
                <div class="stat-value">${weeklyStats.averageThreatScore}</div>
                <div class="stat-label">Avg Threat Score</div>
              </div>
              <div class="stat-card">
                <div class="stat-value">${weeklyStats.totalIOCs}</div>
                <div class="stat-label">IOCs Detected</div>
              </div>
            </div>

            <h3>Top Threat Categories</h3>
            <ul>
              ${weeklyStats.topThreatCategories.map(category => `<li>${escapeHtml(category)}</li>`).join('')}
            </ul>

            <h3>Security Recommendations</h3>
            <ul>
              <li>Continue monitoring critical and high-severity threats</li>
              <li>Review security policies and update as needed</li>
              <li>Consider additional security controls for top threat categories</li>
              <li>Schedule regular security training for your team</li>
            </ul>
          </div>
          
          <div class="footer">
            <p>ExSIEM - Weekly Report</p>
            <p style="font-size: 12px;">Generated: ${new Date().toLocaleString()}</p>
          </div>
        </div>
      </body>
      </html>
    `;

    await mailService.send({
      to: tenant.contactEmail,
      from: process.env.EMAIL_FROM || 'reports@exsiem.io',
      subject: `📊 Weekly Security Report - ${tenant.name}`,
      html: html,
    });

    return true;
  } catch (error) {
    emailLog.error(`Failed to send weekly threat report: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    return false;
  }
}
/**
 * Email a generated scheduled report to its configured recipients, with the PDF
 * attached (and a download link when persisted). Best-effort: returns false
 * without throwing when email is disabled or delivery fails, so a delivery
 * problem never fails the report run itself.
 */
export async function sendScheduledReportEmail(
  recipients: string[],
  opts: { reportName: string; tenantName?: string; format?: string | null; pdfBuffer?: Buffer; downloadUrl?: string | null; periodDays?: number },
): Promise<boolean> {
  return (await sendScheduledReportEmailDetailed(recipients, opts)).sent;
}

export interface ScheduledReportEmailResult {
  sent: boolean;
  /** Why it was not sent — "SENDGRID_API_KEY is not set", the provider's error — or null. */
  reason: string | null;
}

/**
 * The same send, with the reason. The scheduler records a run whose e-mail
 * did not go out as FAILED with this reason; the boolean form above could
 * only say "false", which the scheduler then logged and recorded as "ok".
 */
/**
 * The words of a scheduled report's e-mail. A report that carries a summary
 * (Tenant Health) says it in the subject and the body, so the reader learns
 * who needs a look — or that nobody does — without opening the attachment.
 * Everything from the report is escaped for the HTML part.
 */
export function scheduledReportWords(opts: { reportName: string; downloadUrl?: string | null; summary?: { headline: string; lines: string[]; more: string | null } }): { subject: string; text: string; summaryHtml: string } {
  const link = opts.downloadUrl ? ` Download: ${opts.downloadUrl}` : "";
  const sum = opts.summary;
  if (!sum) return { subject: `ExSIEM Scheduled Report: ${opts.reportName}`, text: `Your scheduled report "${opts.reportName}" is ready.${link}`, summaryHtml: "" };
  const oneLine = (v: string, max: number) => String(v).replace(/[\r\n]+/g, " ").slice(0, max);
  const lines = sum.lines.map((l) => oneLine(l, 600));
  return {
    // No line breaks: a tenant's name must not be able to add a header to the message.
    subject: oneLine(`ExSIEM ${opts.reportName}: ${sum.headline}`, 200),
    text: [`${opts.reportName}: ${sum.headline}.`, ...lines.map((l) => `- ${l}`), ...(sum.more ? [sum.more] : []), `The full report is attached.${link}`].join("\n"),
    summaryHtml: `<p style="font-size:15px;font-weight:bold;color:${lines.length ? "#b91c1c" : "#166534"};">${escapeHtml(sum.headline.charAt(0).toUpperCase() + sum.headline.slice(1))}</p>`
      + (lines.length ? `<ul style="color:#374151;padding-left:18px;">${lines.map((l) => `<li style="margin-bottom:6px;">${escapeHtml(l)}</li>`).join("")}</ul>` : "")
      + (sum.more ? `<p style="color:#6b7280;">${escapeHtml(sum.more)}</p>` : ""),
  };
}

export async function sendScheduledReportEmailDetailed(
  recipients: string[],
  opts: { reportName: string; tenantName?: string; format?: string | null; pdfBuffer?: Buffer; downloadUrl?: string | null; periodDays?: number; summary?: { headline: string; lines: string[]; more: string | null } },
): Promise<ScheduledReportEmailResult> {
  const to = (recipients || []).map((r) => String(r).trim()).filter(Boolean);
  if (to.length === 0) return { sent: false, reason: "no recipients" };
  if (!process.env.SENDGRID_API_KEY) {
    emailLog.info(`Email disabled — would have sent scheduled report "${opts.reportName}" to ${to.length} recipient(s)`);
    return { sent: false, reason: "SENDGRID_API_KEY is not set, so no e-mail can be sent from this install" };
  }
  try {
    const safeName = (opts.reportName || "report").replace(/[^a-zA-Z0-9._-]+/g, "_").slice(0, 80) || "report";
    const attachments = opts.pdfBuffer && opts.pdfBuffer.length
      ? [{ content: opts.pdfBuffer.toString("base64"), filename: `${safeName}.pdf`, type: "application/pdf", disposition: "attachment" }]
      : undefined;
    const period = opts.periodDays ? `${opts.periodDays}-day` : "";
    const linkHtml = opts.downloadUrl
      ? `<p style="margin-top:16px;"><a href="${escapeHtml(opts.downloadUrl)}" style="background:#2563eb;color:#fff;padding:10px 20px;text-decoration:none;border-radius:6px;display:inline-block;">Download report</a></p>`
      : "";
    const { subject, text, summaryHtml } = scheduledReportWords(opts);
    const html = `
      <div style="font-family:Arial,sans-serif;max-width:600px;margin:0 auto;">
        <div style="background:#111827;color:#fff;padding:20px;border-radius:8px 8px 0 0;">
          <h1 style="margin:0;font-size:18px;">ExSIEM Scheduled Report</h1>
        </div>
        <div style="padding:20px;border:1px solid #e5e7eb;border-top:none;border-radius:0 0 8px 8px;">
          <p style="font-size:16px;">Your ${escapeHtml(period)} report <strong>${escapeHtml(opts.reportName)}</strong>${opts.tenantName ? ` for ${escapeHtml(opts.tenantName)}` : ""} is ready.</p>
          ${summaryHtml}
          ${attachments ? `<p style="color:#374151;">The full report is attached as a PDF.</p>` : `<p style="color:#374151;">Open it from your ExSIEM dashboard.</p>`}
          ${linkHtml}
        </div>
      </div>`;
    const from = process.env.EMAIL_FROM || "reports@exsiem.io";
    // Recipients are a configured distribution list. Passing the array as `to`
    // makes SendGrid build one personalization whose visible To header exposes
    // every recipient's address to all the others (and one tenant's report
    // recipients to another). For >1 recipient, hide them in bcc behind a neutral
    // visible To — mirroring the maintenance-alert path. A single recipient can
    // stay in To (nothing to disclose).
    const envelope = to.length > 1 ? { to: from, bcc: to } : { to };
    await mailService.send({
      ...envelope,
      from,
      subject,
      text,
      html,
      ...(attachments ? { attachments } : {}),
    });
    emailLog.info(`Scheduled report emailed`, { report: opts.reportName, recipients: to.length, attached: !!attachments });
    return { sent: true, reason: null };
  } catch (error) {
    emailLog.error(`Failed to send scheduled report email: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    return { sent: false, reason: String((error as any)?.message ?? error).slice(0, 300) };
  }
}
