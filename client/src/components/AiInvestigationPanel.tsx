import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Loader2, Brain, ShieldAlert, ChevronDown, ChevronUp } from 'lucide-react';
import { useMutation } from '@tanstack/react-query';
import { apiJson } from '@/lib/queryClient';
import { motion, AnimatePresence } from 'framer-motion';

interface Props {
  offenseId: string;
  existingInvestigation?: string | null;
  offenseTitle?: string;
  offenseSeverity?: string;
}

interface InvestigateResponse {
  investigation: string;
  offenseId: string;
  generatedAt: string;
  aiUnavailable?: boolean;
  modelUsed?: string;
}

export function AiInvestigationPanel({ offenseId, existingInvestigation, offenseTitle, offenseSeverity }: Props) {
  const [expanded, setExpanded] = useState(!!existingInvestigation);
  const [result, setResult] = useState<string | null>(existingInvestigation || null);

  const investigate = useMutation({
    mutationFn: () =>
      apiJson<InvestigateResponse>(`/api/offenses/${offenseId}/investigate`, 'POST'),
    onSuccess: (data) => {
      setResult(data.investigation);
      setExpanded(true);
    },
    onError: (error: any) => {
      // Deterministic fallback so the user still gets actionable guidance —
      // but B42-P3-02: name the REAL failure class. The old text blamed every
      // outage, timeout and permission error on "no AI provider configured",
      // sending analysts to reconfigure a working provider during a network
      // blip. Classify from the error message/status instead.
      const msg = String(error?.message ?? "");
      let reason: string;
      if (/^40[13](:|\b)/.test(msg) || /permission|unauthorized|session has expired/i.test(msg)) {
        reason = `**Not Permitted**\nYour session or role does not allow AI investigation (${msg.slice(0, 120)}). Re-authenticate or ask an admin for access.`;
      } else if (/timed out|timeout|AbortError/i.test(msg)) {
        reason = `**AI Timed Out**\nThe investigation request timed out — the provider may be overloaded. Try again in a moment.`;
      } else if (/^5\d\d(:|\b)/.test(msg) || /network|fetch failed|unreachable/i.test(msg)) {
        reason = `**Service Error**\nThe investigation service returned an error (${msg.slice(0, 120)}). This is a server/network condition, not a configuration problem — retry, and check service health if it persists.`;
      } else if (/no.*(model|provider)|not configured|unavailable/i.test(msg)) {
        reason = `**AI Unavailable**\nNo AI provider is currently configured for this tenant. Configure one in **AI Models** to enable automated analysis.`;
      } else {
        reason = `**Investigation Failed**\n${msg.slice(0, 160) || "The request failed for an unknown reason."} Retry, and check AI Models / service health if it persists.`;
      }
      setResult(
        `**Attack Summary**\nOffense "${offenseTitle || offenseId}" triggered with ${offenseSeverity || 'unknown'} severity. Manual investigation required.\n\n${reason}\n\n**Recommended Actions**\n- Review correlated alerts and source IPs\n- Check the offense timeline for kill-chain progression\n- Escalate via the **Escalate** button if confidence is high`
      );
      setExpanded(true);
    },
  });

  // Parse markdown-ish sections and render nicely.
  // HTML-escape FIRST so AI output cannot inject markup, then apply the
  // restricted markdown-ish substitutions over the escaped string.
  const escapeHtml = (s: string) =>
    s.replace(/&/g, '&amp;')
     .replace(/</g, '&lt;')
     .replace(/>/g, '&gt;')
     .replace(/"/g, '&quot;')
     .replace(/'/g, '&#39;');

  const renderInvestigation = (text: string) => {
    return (
      <div className="space-y-3 text-sm">
        {text.split('\n\n').map((para, i) => (
          <p
            key={i}
            className="text-muted-foreground leading-relaxed"
            dangerouslySetInnerHTML={{
              __html: escapeHtml(para)
                .replace(/\*\*(.+?)\*\*/g, '<strong class="text-foreground">$1</strong>')
                .replace(/^- /gm, '• ')
                .replace(/\n/g, '<br/>'),
            }}
          />
        ))}
      </div>
    );
  };

  return (
    <Card className="border-blue-500/30 bg-blue-950/20">
      <CardHeader
        className="pb-2 cursor-pointer"
        onClick={() => result && setExpanded((e) => !e)}
      >
        <div className="flex items-center justify-between">
          <CardTitle className="text-sm flex items-center gap-2">
            <Brain className="h-4 w-4 text-blue-400" />
            AI Investigation
            {result && (
              <Badge
                variant="outline"
                className="text-blue-400 border-blue-400/50 text-xs"
              >
                Complete
              </Badge>
            )}
          </CardTitle>
          <div className="flex items-center gap-2">
            {!result && (
              <Button
                size="sm"
                variant="outline"
                className="border-blue-500/50 text-blue-400 hover:bg-blue-500/20 text-xs h-7"
                onClick={(e) => {
                  e.stopPropagation();
                  investigate.mutate();
                }}
                disabled={investigate.isPending}
              >
                {investigate.isPending ? (
                  <>
                    <Loader2 className="h-3 w-3 mr-1 animate-spin" /> Investigating...
                  </>
                ) : (
                  <>
                    <ShieldAlert className="h-3 w-3 mr-1" /> Investigate with AI
                  </>
                )}
              </Button>
            )}
            {result &&
              (expanded ? (
                <ChevronUp className="h-4 w-4 text-muted-foreground" />
              ) : (
                <ChevronDown className="h-4 w-4 text-muted-foreground" />
              ))}
          </div>
        </div>
        {/* Distinguishes this from the "Threat Investigation" card above it
            on offense-detail.tsx: this one is checked against its own
            evidence and, unlike that one, survives a reload — it writes into
            the offense record itself. */}
        <p className="text-xs text-muted-foreground mt-0.5">
          Grounded in this offense's own evidence and saved to the record.
        </p>
      </CardHeader>
      <AnimatePresence>
        {expanded && result && (
          <motion.div
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: 'auto', opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
          >
            <CardContent className="pt-0">
              {renderInvestigation(result)}
              <Button
                size="sm"
                variant="ghost"
                className="mt-3 text-xs text-blue-400 hover:text-blue-300"
                onClick={() => investigate.mutate()}
                disabled={investigate.isPending}
              >
                {investigate.isPending ? 'Re-investigating...' : '↻ Re-investigate'}
              </Button>
            </CardContent>
          </motion.div>
        )}
      </AnimatePresence>
    </Card>
  );
}
