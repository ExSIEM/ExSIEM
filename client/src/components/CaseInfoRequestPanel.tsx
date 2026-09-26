/**
 * Asking someone outside the SOC a question, from the case.
 *
 * The question a disposition most often turns on cannot be answered from
 * telemetry: "this account signed in from Japan — is that expected?" Only the
 * user's manager, HR, or the user knows. There was nowhere in the product to ask
 * it, so an analyst left for email or Slack and the answer — the single fact the
 * whole case turns on — came back somewhere the case never saw. The case then
 * closed with its reasoning off the record.
 *
 * Templates exist because the click cost of asking well is what stops people
 * asking at all: picking "unusual login location" fills the question, names the
 * subject from the case, and leaves one field to complete.
 *
 * Delivery is reported, never assumed. When no notification integration is
 * configured the request still lands on the case and says plainly that nothing
 * carried it — the same contract the SOAR notification executor holds.
 */
import { useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { Badge } from "@/components/ui/badge";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import { MessageSquareQuote, Send, Loader2, CircleCheck, Clock, Plus, X } from "lucide-react";

interface InfoRequest {
  id: string;
  recipient: string;
  recipientRole?: string | null;
  subject?: string | null;
  question: string;
  status: "pending" | "answered" | "declined" | "cancelled";
  answer?: string | null;
  answeredAt?: string | null;
  deliveredVia?: string | null;
  deliveryDetail?: string | null;
  createdAt?: string;
}

/** The questions a SOC actually asks outside itself, phrased so they can be sent as-is. */
const TEMPLATES: Array<{ id: string; label: string; role: string; question: (subject: string) => string }> = [
  {
    id: "travel",
    label: "Unusual login location",
    role: "manager",
    question: (s) =>
      `We've seen a sign-in for ${s || "this account"} from a country it does not normally sign in from. ` +
      `Is this person travelling, or is anyone else expected to be using this account? A yes/no is enough.`,
  },
  {
    id: "access",
    label: "Unexpected access",
    role: "manager",
    question: (s) =>
      `${s || "This account"} accessed a system it has not used before. Is that expected as part of their current role or a recent project?`,
  },
  {
    id: "device",
    label: "Unrecognised device",
    role: "the user",
    question: (s) =>
      `A new device signed in as ${s || "this account"}. Did you set up a new laptop or phone recently, or use a shared machine?`,
  },
  {
    id: "leaver",
    label: "Employment status",
    role: "HR",
    question: (s) =>
      `Can you confirm the current employment status and last working day for ${s || "this account"}? ` +
      `We're checking whether recent activity should still be possible.`,
  },
];

export function CaseInfoRequestPanel({ caseId, subjectHint }: { caseId: string; subjectHint?: string }) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [open, setOpen] = useState(false);
  const [recipient, setRecipient] = useState("");
  const [role, setRole] = useState("");
  const [subject, setSubject] = useState(subjectHint ?? "");
  const [question, setQuestion] = useState("");
  const [answering, setAnswering] = useState<string | null>(null);
  const [answerText, setAnswerText] = useState("");

  const key = [`/api/cases/${caseId}/info-requests`];
  const { data: requests = [], isLoading } = useQuery<InfoRequest[]>({ queryKey: key });

  const ask = useMutation({
    mutationFn: async () =>
      apiJson<InfoRequest>(`/api/cases/${caseId}/info-requests`, "POST", {
        recipient, recipientRole: role || undefined, subject: subject || undefined, question,
      }),
    onSuccess: (row) => {
      queryClient.invalidateQueries({ queryKey: key });
      // The timeline and triage score live on the case query; the server logged an
      // activity and rescored, so refresh the case itself (no query reads /activities).
      queryClient.invalidateQueries({ queryKey: [`/api/cases/${caseId}`] });
      setOpen(false); setRecipient(""); setRole(""); setQuestion("");
      toast({
        title: row.deliveredVia ? "Question sent" : "Question recorded — not delivered",
        description: row.deliveryDetail ?? undefined,
        variant: row.deliveredVia ? undefined : "destructive",
      });
    },
    onError: (e: any) => toast({ title: "Could not create the request", description: String(e?.message ?? e), variant: "destructive" }),
  });

  const record = useMutation({
    mutationFn: async ({ id, answer }: { id: string; answer: string }) =>
      apiJson(`/api/cases/${caseId}/info-requests/${id}/answer`, "POST", { answer, status: "answered" }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: key });
      // The timeline and triage score live on the case query; the server logged an
      // activity and rescored, so refresh the case itself (no query reads /activities).
      queryClient.invalidateQueries({ queryKey: [`/api/cases/${caseId}`] });
      setAnswering(null); setAnswerText("");
      toast({ title: "Answer recorded on the case" });
    },
    onError: (e: any) => toast({ title: "Could not record the answer", description: String(e?.message ?? e), variant: "destructive" }),
  });

  const applyTemplate = (t: typeof TEMPLATES[number]) => {
    setRole(t.role);
    setQuestion(t.question(subject || subjectHint || ""));
  };

  return (
    <Card data-testid="case-info-request-panel">
      <CardHeader className="pb-3">
        <div className="flex items-center justify-between gap-2">
          <CardTitle className="flex items-center gap-2 text-base">
            <MessageSquareQuote className="h-4 w-4" />
            Ask outside the SOC
            {requests.some((r) => r.status === "pending") && (
              <Badge variant="secondary" className="text-[10px]">
                {requests.filter((r) => r.status === "pending").length} awaiting
              </Badge>
            )}
          </CardTitle>
          <Button size="sm" variant={open ? "ghost" : "outline"} className="h-7" onClick={() => setOpen((v) => !v)} data-testid="info-request-toggle">
            {open ? <><X className="mr-1 h-3.5 w-3.5" />Cancel</> : <><Plus className="mr-1 h-3.5 w-3.5" />Ask</>}
          </Button>
        </div>
      </CardHeader>
      <CardContent className="space-y-3">
        {open && (
          <div className="space-y-2 rounded-lg border border-border bg-muted/30 p-3">
            <div className="flex flex-wrap gap-1.5">
              {TEMPLATES.map((t) => (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => applyTemplate(t)}
                  data-testid={`info-request-template-${t.id}`}
                  className="rounded-full border border-border px-2.5 py-1 text-xs text-muted-foreground transition-colors hover:border-primary/40 hover:bg-primary/10 hover:text-foreground"
                >
                  {t.label}
                </button>
              ))}
            </div>
            <div className="grid gap-2 sm:grid-cols-3">
              <Input placeholder="Who to ask (name or email)" value={recipient} onChange={(e) => setRecipient(e.target.value)} data-testid="info-request-recipient" />
              <Input placeholder="Their role (manager, HR…)" value={role} onChange={(e) => setRole(e.target.value)} />
              <Input placeholder="About (account, host…)" value={subject} onChange={(e) => setSubject(e.target.value)} />
            </div>
            <Textarea
              rows={3}
              placeholder="What do you need to know? Pick a template above, or write it yourself."
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              data-testid="info-request-question"
            />
            <div className="flex items-center justify-end">
              <Button size="sm" disabled={!recipient.trim() || !question.trim() || ask.isPending} onClick={() => ask.mutate()} data-testid="info-request-send">
                {ask.isPending ? <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" /> : <Send className="mr-1 h-3.5 w-3.5" />}
                Send question
              </Button>
            </div>
          </div>
        )}

        {isLoading ? (
          <div className="flex items-center gap-2 text-sm text-muted-foreground">
            <Loader2 className="h-3.5 w-3.5 animate-spin" /> Loading…
          </div>
        ) : requests.length === 0 ? (
          !open && (
            <p className="text-sm text-muted-foreground">
              Nothing asked yet. When the answer depends on someone outside the SOC — a user's manager, HR, an asset
              owner — ask here so the answer lands on the case instead of in an inbox.
            </p>
          )
        ) : (
          <div className="space-y-2">
            {requests.map((r) => (
              <div key={r.id} data-testid="info-request-row" className="rounded-lg border border-border p-2.5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-medium">{r.recipient}</span>
                  {r.recipientRole && <span className="text-xs text-muted-foreground">({r.recipientRole})</span>}
                  {r.status === "pending" ? (
                    <Badge variant="outline" className="gap-1 text-[10px]"><Clock className="h-2.5 w-2.5" />awaiting reply</Badge>
                  ) : r.status === "answered" ? (
                    <Badge className="gap-1 bg-emerald-500/15 text-[10px] text-emerald-600 hover:bg-emerald-500/15 dark:text-emerald-400">
                      <CircleCheck className="h-2.5 w-2.5" />answered
                    </Badge>
                  ) : (
                    <Badge variant="secondary" className="text-[10px]">{r.status}</Badge>
                  )}
                  {/* Never let a request LOOK sent when nothing carried it. */}
                  {!r.deliveredVia && r.status === "pending" && (
                    <span className="text-[10px] text-amber-600 dark:text-amber-400" title={r.deliveryDetail ?? undefined}>
                      not delivered by ExSIEM — send it yourself
                    </span>
                  )}
                </div>
                <p className="mt-1 text-xs text-muted-foreground">{r.question}</p>
                {r.answer && (
                  <p className="mt-1.5 rounded bg-emerald-500/10 p-2 text-xs text-foreground" data-testid="info-request-answer">
                    <span className="font-medium">Answer:</span> {r.answer}
                  </p>
                )}
                {r.status === "pending" && (
                  answering === r.id ? (
                    <div className="mt-2 space-y-1.5">
                      <Textarea rows={2} placeholder="What did they say?" value={answerText} onChange={(e) => setAnswerText(e.target.value)} data-testid="info-request-answer-input" />
                      <div className="flex justify-end gap-1.5">
                        <Button size="sm" variant="ghost" className="h-7" onClick={() => { setAnswering(null); setAnswerText(""); }}>Cancel</Button>
                        <Button size="sm" className="h-7" disabled={!answerText.trim() || record.isPending} onClick={() => record.mutate({ id: r.id, answer: answerText })} data-testid="info-request-answer-save">
                          Record answer
                        </Button>
                      </div>
                    </div>
                  ) : (
                    <Button size="sm" variant="outline" className="mt-2 h-7" onClick={() => { setAnswering(r.id); setAnswerText(""); }} data-testid="info-request-answer-open">
                      Record their answer
                    </Button>
                  )
                )}
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
