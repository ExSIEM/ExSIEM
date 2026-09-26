import { useState, useMemo } from "react";
import { useLocation } from "wouter";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { NumberInput } from "@/components/ui/number-input";
import { Badge } from "@/components/ui/badge";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Checkbox } from "@/components/ui/checkbox";
import { Progress } from "@/components/ui/progress";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import SIEMNavigation from "@/components/SIEMNavigation";
import { PageContainer } from "@/components/layout/PageContainer";
import { csvCell } from "@/lib/csv";
import { localInputToIso } from "@/lib/dates";

/** ISO → the local wall-clock value a datetime-local input displays. The old
 *  `.slice(0, 16)` of the ISO string showed (and round-tripped) UTC, so the
 *  GDPR 72 h / HIPAA 60-day deadlines were computed from a time off by the
 *  browser's UTC offset. */
function isoToLocalInput(v: string | undefined | null): string {
  if (!v) return "";
  const d = new Date(v);
  if (isNaN(d.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}
import {
  AlertTriangle,
  Shield,
  Plus,
  ChevronRight,
  ChevronLeft,
  CheckCircle,
  Clock,
  FileText,
  DollarSign,
  Globe,
  Building2,
  Database,
  Loader2,
  RefreshCw,
  AlertCircle,
  TrendingUp,
  Lock,
  Users,
} from "lucide-react";

// ─── Types ────────────────────────────────────────────────────────────────────

type DataType = "pii" | "phi" | "pci" | "financial" | "credentials" | "ip" | "government" | "children_data";
type BreachType = "data_exfiltration" | "ransomware" | "unauthorized_access" | "insider_threat" | "malware" | "phishing" | "supply_chain" | "unknown";
type IndustryVertical = "healthcare" | "finance" | "retail" | "government" | "education" | "technology" | "other";
type AssessmentStatus = "draft" | "active" | "finalized";

interface RegulationExposure {
  regulation: string;
  jurisdiction: string;
  applies: boolean;
  minFine: number;
  maxFine: number;
  likelyFine: number;
  currency: string;
  usdMinFine: number;
  usdMaxFine: number;
  usdLikelyFine: number;
  dataTypesTriggering: DataType[];
  notificationDeadlineDays: number;
  notificationDeadlineDate: string;
  tier?: string;
  notes: string[];
  mitigationsApplied: string[];
}

interface CalculatedExposure {
  regulations: Record<string, RegulationExposure>;
  totalMinFineUSD: number;
  totalMaxFineUSD: number;
  totalLikelyFineUSD: number;
  reputationScore: number;
  mitigationFactors: string[];
  aiNarrative: string;
  notificationDeadlines: Record<string, string>;
}

interface BreachAssessment {
  id: string;
  tenantId: string;
  offenseId?: string;
  assessmentName: string;
  status: AssessmentStatus;
  breachType: BreachType;
  dataTypesExposed: DataType[];
  estimatedRecordsAffected: number;
  affectedCountries: string[];
  affectedUSStates: string[];
  industryVertical: IndustryVertical;
  annualRevenue?: string;
  hasEncryption: boolean;
  hasDataBackups: boolean;
  hasIncidentResponsePlan: boolean;
  hasPriorViolations: boolean;
  breachDiscoveredAt: string;
  breachOccurredAt?: string;
  totalMinFine: string;
  totalMaxFine: string;
  totalLikelyFine: string;
  reputationScore: number;
  mitigationFactors: string[];
  aiNarrative?: string;
  exposure?: CalculatedExposure;
  createdAt: string;
  updatedAt: string;
}

// ─── Constants ────────────────────────────────────────────────────────────────

const BREACH_TYPES: { value: BreachType; label: string; icon: string }[] = [
  { value: "data_exfiltration", label: "Data Exfiltration", icon: "📤" },
  { value: "ransomware", label: "Ransomware", icon: "🔒" },
  { value: "unauthorized_access", label: "Unauthorized Access", icon: "🚪" },
  { value: "insider_threat", label: "Insider Threat", icon: "👤" },
  { value: "malware", label: "Malware Infection", icon: "🦠" },
  { value: "phishing", label: "Phishing Attack", icon: "🎣" },
  { value: "supply_chain", label: "Supply Chain Attack", icon: "⛓️" },
  { value: "unknown", label: "Unknown / Investigating", icon: "❓" },
];

const DATA_TYPES: { value: DataType; label: string; description: string; icon: string }[] = [
  { value: "pii", label: "PII", description: "Names, SSNs, addresses, emails", icon: "👤" },
  { value: "phi", label: "PHI", description: "Medical records, diagnoses, prescriptions", icon: "🏥" },
  { value: "pci", label: "PCI / Payment Cards", description: "Credit/debit card numbers, CVVs", icon: "💳" },
  { value: "financial", label: "Financial Data", description: "Bank accounts, routing numbers", icon: "🏦" },
  { value: "credentials", label: "Credentials", description: "Passwords, API keys, hashes", icon: "🔑" },
  { value: "ip", label: "Intellectual Property", description: "Source code, trade secrets", icon: "💡" },
  { value: "government", label: "Government / Classified", description: "FOUO, classified documents", icon: "🏛️" },
  { value: "children_data", label: "Children's Data (COPPA)", description: "Data from users under 13", icon: "👶" },
];

const COUNTRIES: { code: string; name: string; flag: string }[] = [
  { code: "US", name: "United States", flag: "🇺🇸" },
  { code: "EU", name: "European Union", flag: "🇪🇺" },
  { code: "GB", name: "United Kingdom", flag: "🇬🇧" },
  { code: "CA", name: "Canada", flag: "🇨🇦" },
  { code: "BR", name: "Brazil", flag: "🇧🇷" },
  { code: "SG", name: "Singapore", flag: "🇸🇬" },
  { code: "AU", name: "Australia", flag: "🇦🇺" },
  { code: "JP", name: "Japan", flag: "🇯🇵" },
  { code: "IN", name: "India", flag: "🇮🇳" },
  { code: "DE", name: "Germany", flag: "🇩🇪" },
  { code: "FR", name: "France", flag: "🇫🇷" },
];

const US_STATES: { code: string; name: string }[] = [
  { code: "CA", name: "California (CCPA)" },
  { code: "NY", name: "New York (SHIELD Act)" },
  { code: "TX", name: "Texas" },
  { code: "FL", name: "Florida" },
  { code: "IL", name: "Illinois (BIPA)" },
  { code: "VA", name: "Virginia (CDPA)" },
  { code: "CO", name: "Colorado (CPA)" },
  { code: "WA", name: "Washington (My Health MY Data)" },
  { code: "MA", name: "Massachusetts" },
  { code: "NV", name: "Nevada" },
];

const INDUSTRY_VERTICALS: { value: IndustryVertical; label: string }[] = [
  { value: "healthcare", label: "Healthcare" },
  { value: "finance", label: "Finance / Banking" },
  { value: "retail", label: "Retail / E-Commerce" },
  { value: "government", label: "Government / Public Sector" },
  { value: "education", label: "Education" },
  { value: "technology", label: "Technology / SaaS" },
  { value: "other", label: "Other" },
];

// ─── Helpers ─────────────────────────────────────────────────────────────────

function formatCurrency(amount: number, currency = "USD"): string {
  if (!isFinite(amount) || isNaN(amount)) return "$0";
  if (amount >= 1_000_000_000) return `$${(amount / 1_000_000_000).toFixed(1)}B`;
  if (amount >= 1_000_000) return `$${(amount / 1_000_000).toFixed(1)}M`;
  if (amount >= 1_000) return `$${(amount / 1_000).toFixed(0)}K`;
  return `$${amount.toLocaleString()}`;
}

function getDeadlineCountdown(deadline: string): { days: number; hours: number; urgent: boolean; overdue: boolean } {
  const now = Date.now();
  const d = new Date(deadline);
  if (!deadline || isNaN(d.getTime())) return { days: 0, hours: 0, urgent: false, overdue: false };
  const target = d.getTime();
  const diffMs = target - now;
  const diffHours = diffMs / (1000 * 60 * 60);
  const days = Math.floor(diffHours / 24);
  const hours = Math.floor(diffHours % 24);
  return {
    days,
    hours,
    urgent: diffHours < 48 && diffHours > 0,
    overdue: diffMs < 0,
  };
}

function getStatusColor(status: AssessmentStatus): string {
  switch (status) {
    case "draft": return "bg-gray-500/20 text-muted-foreground border-gray-500/30";
    case "active": return "bg-yellow-500/20 text-yellow-400 border-yellow-500/30";
    case "finalized": return "bg-green-500/20 text-green-400 border-green-500/30";
  }
}

function getReputationColor(score: number): string {
  if (score >= 70) return "text-green-400";
  if (score >= 40) return "text-yellow-400";
  return "text-red-400";
}

// ─── Step Components ──────────────────────────────────────────────────────────

interface StepProps {
  form: Partial<BreachAssessment>;
  onChange: (updates: Partial<BreachAssessment>) => void;
}

function StepIncidentDetails({ form, onChange }: StepProps) {
  return (
    <div className="space-y-6">
      <div>
        <Label className="text-sm font-medium text-foreground/80 mb-2 block">Breach Type</Label>
        <div className="grid grid-cols-2 gap-2">
          {BREACH_TYPES.map(bt => (
            <button
              key={bt.value}
              onClick={() => onChange({ breachType: bt.value })}
              className={`flex items-center gap-2 p-3 rounded-lg border text-left transition-colors ${
                form.breachType === bt.value
                  ? "border-blue-500 bg-blue-500/20 text-blue-300"
                  : "border-border bg-muted/50 text-foreground/80 hover:border-muted-foreground/50"
              }`}
            >
              <span className="text-xl">{bt.icon}</span>
              <span className="text-sm font-medium">{bt.label}</span>
            </button>
          ))}
        </div>
      </div>

      <div>
        <Label className="text-sm font-medium text-foreground/80 mb-1 block">Assessment Name</Label>
        <Input
          value={form.assessmentName || ""}
          onChange={e => onChange({ assessmentName: e.target.value })}
          placeholder="e.g., Q2 2025 Customer DB Exfiltration"
         
        />
      </div>

      <div>
        <Label className="text-sm font-medium text-foreground/80 mb-1 block">Link to Offense (optional)</Label>
        <Input
          value={form.offenseId || ""}
          onChange={e => onChange({ offenseId: e.target.value })}
          placeholder="Offense ID (auto-detects data types from logs)"
         
        />
      </div>

      <div className="grid grid-cols-2 gap-4">
        <div>
          <Label className="text-sm font-medium text-foreground/80 mb-1 block">Breach Discovered At</Label>
          <Input
            type="datetime-local"
            value={isoToLocalInput(form.breachDiscoveredAt)}
            onChange={e => onChange({ breachDiscoveredAt: localInputToIso(e.target.value) ?? "" })}
           
          />
        </div>
        <div>
          <Label className="text-sm font-medium text-foreground/80 mb-1 block">Breach Occurred At (estimate)</Label>
          <Input
            type="datetime-local"
            value={isoToLocalInput(form.breachOccurredAt)}
            onChange={e => onChange({ breachOccurredAt: localInputToIso(e.target.value) ?? "" })}
           
          />
        </div>
      </div>
    </div>
  );
}

function StepDataExposure({ form, onChange }: StepProps) {
  const toggleDataType = (code: DataType, checked: boolean) => {
    const arr = (form.dataTypesExposed || []) as DataType[];
    onChange({ dataTypesExposed: checked ? [...arr, code] : arr.filter(c => c !== code) });
  };

  const toggleCountry = (code: string, checked: boolean) => {
    const arr = form.affectedCountries || [];
    onChange({ affectedCountries: checked ? [...arr, code] : arr.filter(c => c !== code) });
  };

  const toggleState = (code: string, checked: boolean) => {
    const arr = form.affectedUSStates || [];
    onChange({ affectedUSStates: checked ? [...arr, code] : arr.filter(c => c !== code) });
  };

  return (
    <div className="space-y-6">
      <div>
        <Label className="text-sm font-medium text-foreground/80 mb-3 block">Data Types Exposed</Label>
        <div className="grid grid-cols-2 gap-2">
          {DATA_TYPES.map(dt => (
            <label
              key={dt.value}
              className={`flex items-start gap-3 p-3 rounded-lg border cursor-pointer transition-colors ${
                (form.dataTypesExposed || []).includes(dt.value)
                  ? "border-orange-500 bg-orange-500/10"
                  : "border-border bg-muted/50 hover:border-muted-foreground/50"
              }`}
            >
              <Checkbox
                checked={(form.dataTypesExposed || []).includes(dt.value)}
                onCheckedChange={(v) => toggleDataType(dt.value, !!v)}
                className="mt-0.5"
              />
              <div>
                <div className="flex items-center gap-1">
                  <span>{dt.icon}</span>
                  <span className="text-sm font-medium text-foreground">{dt.label}</span>
                </div>
                <p className="text-xs text-muted-foreground mt-0.5">{dt.description}</p>
              </div>
            </label>
          ))}
        </div>
      </div>

      <div>
        <Label className="text-sm font-medium text-foreground/80 mb-1 block">
          Estimated Records Affected
          <span className="text-xs text-muted-foreground ml-2">Each unique individual = 1 record</span>
        </Label>
        <NumberInput
          min={0}
          value={form.estimatedRecordsAffected || null}
          onValueChange={(v) => onChange({ estimatedRecordsAffected: v })}
          fallback={0}
          placeholder="e.g., 50000"
         
        />
      </div>

      <div>
        <Label className="text-sm font-medium text-foreground/80 mb-3 block">Affected Countries / Jurisdictions</Label>
        <div className="grid grid-cols-3 gap-2">
          {COUNTRIES.map(c => (
            <label
              key={c.code}
              className={`flex items-center gap-2 p-2 rounded-lg border cursor-pointer text-sm transition-colors ${
                (form.affectedCountries || []).includes(c.code)
                  ? "border-blue-500 bg-blue-500/10 text-blue-300"
                  : "border-border bg-muted/50 text-foreground/80 hover:border-muted-foreground/50"
              }`}
            >
              <Checkbox
                checked={(form.affectedCountries || []).includes(c.code)}
                onCheckedChange={(v) => toggleCountry(c.code, !!v)}
              />
              <span>{c.flag}</span>
              <span>{c.name}</span>
            </label>
          ))}
        </div>
      </div>

      {(form.affectedCountries || []).includes("US") && (
        <div>
          <Label className="text-sm font-medium text-foreground/80 mb-3 block">US States (for state laws)</Label>
          <div className="grid grid-cols-2 gap-2">
            {US_STATES.map(s => (
              <label
                key={s.code}
                className={`flex items-center gap-2 p-2 rounded-lg border cursor-pointer text-sm transition-colors ${
                  (form.affectedUSStates || []).includes(s.code)
                    ? "border-purple-500 bg-purple-500/10 text-purple-300"
                    : "border-border bg-muted/50 text-foreground/80 hover:border-muted-foreground/50"
                }`}
              >
                <Checkbox
                  checked={(form.affectedUSStates || []).includes(s.code)}
                  onCheckedChange={(v) => toggleState(s.code, !!v)}
                />
                <span>{s.name}</span>
              </label>
            ))}
          </div>
        </div>
      )}

      <div>
        <Label className="text-sm font-medium text-foreground/80 mb-1 block">Industry Vertical</Label>
        <Select value={form.industryVertical || "other"} onValueChange={v => onChange({ industryVertical: v as IndustryVertical })}>
          <SelectTrigger>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {INDUSTRY_VERTICALS.map(iv => (
              <SelectItem key={iv.value} value={iv.value}>{iv.label}</SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
    </div>
  );
}

function StepOrgProfile({ form, onChange }: StepProps) {
  return (
    <div className="space-y-6">
      <div>
        <Label className="text-sm font-medium text-foreground/80 mb-1 block">
          Annual Revenue (USD) — Optional
          <span className="text-xs text-muted-foreground ml-2">Used for GDPR % of global turnover calculation</span>
        </Label>
        <div className="relative">
          <span className="absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground">$</span>
          <Input
            type="number"
            min="0"
            value={form.annualRevenue || ""}
            onChange={e => onChange({ annualRevenue: e.target.value })}
            placeholder="e.g., 50000000"
            className="pl-8"
          />
        </div>
        {form.annualRevenue && !isNaN(parseFloat(form.annualRevenue)) && (
          <p className="text-xs text-muted-foreground mt-1">
            = ${(parseFloat(form.annualRevenue) / 1_000_000).toFixed(1)}M annual revenue
          </p>
        )}
      </div>

      <div className="space-y-4">
        <p className="text-sm font-medium text-foreground/80">Security Controls in Place</p>

        {[
          {
            key: "hasEncryption" as keyof BreachAssessment,
            label: "Encryption at Rest",
            desc: "All sensitive data is encrypted at rest (AES-256 or equivalent). Reduces GDPR fine by 30%.",
            icon: <Lock className="w-4 h-4 text-blue-400" />,
          },
          {
            key: "hasDataBackups" as keyof BreachAssessment,
            label: "Secure Data Backups",
            desc: "Regular encrypted backups maintained and tested. Relevant for ransomware scenarios.",
            icon: <Database className="w-4 h-4 text-green-400" />,
          },
          {
            key: "hasIncidentResponsePlan" as keyof BreachAssessment,
            label: "Incident Response Plan",
            desc: "Documented and rehearsed IR plan. Reduces HIPAA/CCPA fine tiers and demonstrates due diligence.",
            icon: <Shield className="w-4 h-4 text-purple-400" />,
          },
          {
            key: "hasPriorViolations" as keyof BreachAssessment,
            label: "Prior Regulatory Violations",
            desc: "Organization has had prior data breach violations or regulatory fines. Increases exposure.",
            icon: <AlertTriangle className="w-4 h-4 text-red-400" />,
          },
        ].map(control => (
          <div
            key={control.key}
            className="flex items-start justify-between p-4 rounded-lg border border-border bg-muted/50"
          >
            <div className="flex items-start gap-3">
              {control.icon}
              <div>
                <p className="text-sm font-medium text-foreground">{control.label}</p>
                <p className="text-xs text-muted-foreground mt-0.5">{control.desc}</p>
              </div>
            </div>
            <Switch
              checked={!!(form as any)[control.key]}
              onCheckedChange={v => onChange({ [control.key]: v } as Partial<BreachAssessment>)}
              className={control.key === "hasPriorViolations" ? "data-[state=checked]:bg-red-500" : ""}
            />
          </div>
        ))}
      </div>
    </div>
  );
}

function StepExposureReport({ assessment }: { assessment: BreachAssessment & { exposure?: CalculatedExposure } }) {
  // Hooks must run before any conditional return, or the hook count changes
  // between the "no exposure yet" and "exposure loaded" renders → React throws
  // "rendered more hooks than during the previous render" and the report crashes.
  const { toast } = useToast();
  const [, setLocation] = useLocation();
  const exposure = assessment.exposure;
  if (!exposure) {
    return (
      <div className="flex items-center justify-center h-40">
        <Loader2 className="w-8 h-8 animate-spin text-blue-400" />
        <span className="ml-3 text-muted-foreground">Calculating regulatory exposure...</span>
      </div>
    );
  }

  const appliedRegs = Object.values(exposure.regulations).filter(r => r.applies);

  const handleExportCsv = () => {
    try {
      const rows: string[][] = [["Field", "Value"]];
      rows.push(["Assessment", assessment.assessmentName || "Untitled"]);
      rows.push(["Estimated Total Regulatory Exposure (USD)", String(exposure.totalLikelyFineUSD)]);
      rows.push(["Minimum (USD)", String(exposure.totalMinFineUSD)]);
      rows.push(["Maximum (USD)", String(exposure.totalMaxFineUSD)]);
      rows.push(["Reputation Damage Score", `${exposure.reputationScore}/100`]);
      rows.push([]);
      rows.push(["Regulation", "Jurisdiction", "Likely Fine (USD)", "Min (USD)", "Max (USD)"]);
      appliedRegs.forEach(reg => {
        rows.push([reg.regulation, reg.jurisdiction, String(reg.usdLikelyFine), String(reg.usdMinFine), String(reg.usdMaxFine)]);
      });
      const csv = rows.map(r => r.map(csvCell).join(",")).join("\n");
      const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `breach-exposure-${(assessment.assessmentName || "report").replace(/\s+/g, "-").toLowerCase()}-${new Date().toISOString().slice(0, 10)}.csv`;
      document.body.appendChild(anchor);
      anchor.click();
      document.body.removeChild(anchor);
      URL.revokeObjectURL(url);
      toast({ title: "Report exported", description: "Regulatory exposure report downloaded as CSV." });
    } catch (err: any) {
      toast({ title: "Export failed", description: err?.message || "Could not export report.", variant: "destructive" });
    }
  };

  const handleCreateComplianceCase = () => {
    // A deep-link trigger, not a persistent view-state field — cases.tsx reads
    // it once, opens Create New Case pre-filled, then strips it from the URL
    // (the same one-shot pattern log-search.tsx's ?q= and the case observable
    // pivot's ?case= already use). Without this, the button only navigated to
    // a blank queue and the analyst retyped the exposure figures from memory.
    const title = `Regulatory exposure review — ${assessment.assessmentName || "Untitled assessment"}`;
    const regNames = appliedRegs.map(r => r.regulation).join(", ");
    const description = [
      `Estimated regulatory exposure: ${formatCurrency(exposure.totalLikelyFineUSD)} (range ${formatCurrency(exposure.totalMinFineUSD)}–${formatCurrency(exposure.totalMaxFineUSD)}).`,
      regNames ? `Applicable regulations: ${regNames}.` : "No regulations were found to apply.",
      `Reputation damage score: ${exposure.reputationScore}/100.`,
    ].join(" ");
    toast({ title: "Opening Case Management", description: "Create a compliance case from the exposure assessment." });
    setLocation(`/cases?create=1&title=${encodeURIComponent(title)}&description=${encodeURIComponent(description)}`);
  };

  return (
    <div className="space-y-6">
      {/* Big number */}
      <div className="text-center p-6 rounded-xl border border-red-500/30 bg-red-500/5">
        <p className="text-sm font-medium text-muted-foreground uppercase tracking-wider mb-2">Estimated Total Regulatory Exposure</p>
        <p className="text-5xl font-bold text-red-400 tabular-nums">
          {formatCurrency(exposure.totalLikelyFineUSD)}
        </p>
        <p className="text-sm text-muted-foreground mt-2">
          Range: <span className="text-foreground/80">{formatCurrency(exposure.totalMinFineUSD)}</span>
          {" — "}
          <span className="text-foreground/80">{formatCurrency(exposure.totalMaxFineUSD)}</span>
        </p>
        {appliedRegs.length > 0 && (
          <p className="text-xs text-muted-foreground mt-1">{appliedRegs.length} regulation{appliedRegs.length !== 1 ? "s" : ""} triggered</p>
        )}
      </div>

      {/* Reputation score */}
      <div className="flex items-center gap-4 p-4 rounded-lg border border-border bg-muted/50">
        <TrendingUp className="w-5 h-5 text-muted-foreground shrink-0" />
        <div className="flex-1">
          <div className="flex items-center justify-between mb-1">
            <span className="text-sm font-medium text-foreground/80">Reputation Damage Score</span>
            <span className={`text-lg font-bold ${getReputationColor(exposure.reputationScore)}`}>
              {exposure.reputationScore}/100
            </span>
          </div>
          <Progress
            value={exposure.reputationScore}
            className="h-2"
          />
          <p className="text-xs text-muted-foreground mt-1">
            {exposure.reputationScore >= 70 ? "Low reputational impact" :
             exposure.reputationScore >= 40 ? "Moderate reputational impact — consider PR response" :
             "HIGH reputational impact — proactive disclosure strategy recommended"}
          </p>
        </div>
      </div>

      {/* Per-regulation breakdown */}
      {appliedRegs.length > 0 && (
        <div>
          <h4 className="text-sm font-medium text-foreground/80 mb-3">Per-Regulation Breakdown</h4>
          <div className="rounded-lg border border-gray-700 overflow-hidden">
            <Table>
              <TableHeader>
                <TableRow className="border-border bg-muted">
                  <TableHead className="text-muted-foreground">Regulation</TableHead>
                  <TableHead className="text-muted-foreground">Jurisdiction</TableHead>
                  <TableHead className="text-muted-foreground">Data Affected</TableHead>
                  <TableHead className="text-muted-foreground text-right">Likely Fine</TableHead>
                  <TableHead className="text-muted-foreground">Notification Deadline</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {appliedRegs.map(reg => {
                  const countdown = getDeadlineCountdown(reg.notificationDeadlineDate);
                  return (
                    <TableRow key={reg.regulation} className="border-border hover:bg-muted/50">
                      <TableCell>
                        <div>
                          <span className="font-medium text-foreground">{reg.regulation}</span>
                          {reg.tier && (
                            <p className="text-xs text-muted-foreground mt-0.5">{reg.tier}</p>
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="text-foreground/80">{reg.jurisdiction}</TableCell>
                      <TableCell>
                        <div className="flex flex-wrap gap-1">
                          {reg.dataTypesTriggering.slice(0, 3).map(dt => (
                            <span key={dt} className="text-xs px-1.5 py-0.5 rounded bg-orange-500/20 text-orange-300 border border-orange-500/30">
                              {dt.toUpperCase()}
                            </span>
                          ))}
                          {reg.dataTypesTriggering.length > 3 && (
                            <span className="text-xs text-muted-foreground">+{reg.dataTypesTriggering.length - 3}</span>
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="text-right">
                        <div>
                          <span className="font-bold text-red-400">{formatCurrency(reg.usdLikelyFine)}</span>
                          <p className="text-xs text-muted-foreground">
                            {formatCurrency(reg.usdMinFine)}–{formatCurrency(reg.usdMaxFine)}
                          </p>
                        </div>
                      </TableCell>
                      <TableCell>
                        <div className={`flex items-center gap-1 text-sm ${
                          countdown.overdue ? "text-red-400" :
                          countdown.urgent ? "text-yellow-400" :
                          "text-foreground/80"
                        }`}>
                          <Clock className="w-3.5 h-3.5 shrink-0" />
                          {countdown.overdue ? (
                            <span>OVERDUE</span>
                          ) : countdown.days === 0 ? (
                            <span>{countdown.hours}h remaining</span>
                          ) : (
                            <span>{countdown.days}d {countdown.hours}h</span>
                          )}
                        </div>
                        <p className="text-xs text-muted-foreground mt-0.5">
                          {reg.notificationDeadlineDate && !isNaN(new Date(reg.notificationDeadlineDate).getTime()) ? new Date(reg.notificationDeadlineDate).toLocaleDateString() : "—"}
                        </p>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </div>
        </div>
      )}

      {appliedRegs.length === 0 && (
        <div className="p-6 text-center rounded-lg border border-border bg-muted/50">
          <CheckCircle className="w-8 h-8 text-green-400 mx-auto mb-2" />
          <p className="text-foreground/80">No applicable regulations detected based on current data.</p>
          <p className="text-xs text-muted-foreground mt-1">Select affected countries and data types to trigger regulations.</p>
        </div>
      )}

      {/* Mitigation factors */}
      {exposure.mitigationFactors.length > 0 && (
        <div>
          <h4 className="text-sm font-medium text-foreground/80 mb-3">Mitigation Factors Applied</h4>
          <div className="space-y-2">
            {exposure.mitigationFactors.map(factor => (
              <div key={factor} className="flex items-center gap-2 p-2 rounded-lg bg-green-500/10 border border-green-500/20">
                <CheckCircle className="w-4 h-4 text-green-400 shrink-0" />
                <span className="text-sm text-green-300">{factor}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* AI narrative */}
      {exposure.aiNarrative && (
        <div className="p-4 rounded-lg border border-blue-500/30 bg-blue-500/5">
          <h4 className="text-sm font-medium text-blue-300 mb-2 flex items-center gap-2">
            <FileText className="w-4 h-4" />
            AI Analysis
          </h4>
          <p className="text-sm text-foreground/80 leading-relaxed">{exposure.aiNarrative}</p>
        </div>
      )}

      {/* Notes per regulation */}
      {appliedRegs.some(r => r.notes?.length > 0) && (
        <div>
          <h4 className="text-sm font-medium text-foreground/80 mb-3">Regulatory Notes</h4>
          <div className="space-y-3">
            {appliedRegs.filter(r => r.notes?.length > 0).map(reg => (
              <div key={reg.regulation} className="p-3 rounded-lg border border-border bg-muted/50">
                <p className="text-sm font-medium text-foreground mb-1">{reg.regulation}</p>
                <ul className="space-y-1">
                  {reg.notes.map((note, i) => (
                    <li key={i} className="text-xs text-muted-foreground flex items-start gap-1">
                      <span className="text-gray-600 mt-0.5">•</span>
                      {note}
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Action buttons */}
      <div className="flex gap-3 pt-2">
        <Button variant="outline" className="border-gray-600 text-foreground/80 hover:bg-gray-700 gap-2" onClick={handleExportCsv}>
          <FileText className="w-4 h-4" />
          Export as CSV
        </Button>
        <Button className="bg-blue-600 hover:bg-blue-700 gap-2" onClick={handleCreateComplianceCase}>
          <Shield className="w-4 h-4" />
          Create Compliance Case
        </Button>
      </div>
    </div>
  );
}

// ─── Main Page ────────────────────────────────────────────────────────────────

const STEPS = [
  { id: 1, label: "Incident Details", icon: AlertTriangle },
  { id: 2, label: "Data Exposure", icon: Database },
  { id: 3, label: "Org Profile", icon: Building2 },
  { id: 4, label: "Exposure Report", icon: DollarSign },
];

const EMPTY_FORM: Partial<BreachAssessment> = {
  assessmentName: "",
  status: "draft",
  breachType: "unknown",
  dataTypesExposed: [],
  estimatedRecordsAffected: 0,
  affectedCountries: [],
  affectedUSStates: [],
  industryVertical: "other",
  hasEncryption: false,
  hasDataBackups: false,
  hasIncidentResponsePlan: false,
  hasPriorViolations: false,
  breachDiscoveredAt: new Date().toISOString(),
};

export default function BreachCalculator() {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [currentStep, setCurrentStep] = useState(1);
  const [form, setForm] = useState<Partial<BreachAssessment>>(EMPTY_FORM);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [isCreating, setIsCreating] = useState(false);

  const { data: assessments = [], isLoading, isError: assessmentsError } = useQuery<BreachAssessment[]>({
    queryKey: ["/api/breach-assessments"],
    retry: false,
  });

  const { data: selectedAssessment, isLoading: selectedLoading } = useQuery<BreachAssessment & { exposure?: CalculatedExposure }>({
    queryKey: ["/api/breach-assessments", selectedId],
    queryFn: () => apiJson(`/api/breach-assessments/${selectedId}`),
    enabled: !!selectedId,
  });

  const createMutation = useMutation({
    mutationFn: (data: Partial<BreachAssessment>) =>
      apiJson<BreachAssessment & { exposure?: CalculatedExposure }>("/api/breach-assessments", "POST", data),
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ["/api/breach-assessments"] });
      setSelectedId(data.id);
      setIsCreating(false);
      setCurrentStep(4);
      toast({ title: "Assessment created", description: "Regulatory exposure calculated." });
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: Partial<BreachAssessment> }) =>
      apiJson<BreachAssessment & { exposure?: CalculatedExposure }>(`/api/breach-assessments/${id}`, "PATCH", data),
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ["/api/breach-assessments"] });
      queryClient.invalidateQueries({ queryKey: ["/api/breach-assessments", data.id] });
      setCurrentStep(4);
      toast({ title: "Assessment updated", description: "Regulatory exposure recalculated." });
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const handleFormChange = (updates: Partial<BreachAssessment>) => {
    setForm(prev => ({ ...prev, ...updates }));
  };

  const handleSubmitStep = () => {
    if (currentStep < 4) {
      setCurrentStep(prev => prev + 1);
    } else {
      // Save / recalculate
      if (isCreating || !selectedId) {
        createMutation.mutate(form);
      } else {
        updateMutation.mutate({ id: selectedId, data: form });
      }
    }
  };

  const startNewAssessment = () => {
    setIsCreating(true);
    setSelectedId(null);
    setForm({ ...EMPTY_FORM, breachDiscoveredAt: new Date().toISOString() });
    setCurrentStep(1);
  };

  const selectAssessment = (assessment: BreachAssessment) => {
    setSelectedId(assessment.id);
    setIsCreating(false);
    setForm({
      assessmentName: assessment.assessmentName,
      status: assessment.status,
      breachType: assessment.breachType,
      dataTypesExposed: assessment.dataTypesExposed,
      estimatedRecordsAffected: assessment.estimatedRecordsAffected,
      affectedCountries: assessment.affectedCountries,
      affectedUSStates: assessment.affectedUSStates,
      industryVertical: assessment.industryVertical,
      annualRevenue: assessment.annualRevenue,
      hasEncryption: assessment.hasEncryption,
      hasDataBackups: assessment.hasDataBackups,
      hasIncidentResponsePlan: assessment.hasIncidentResponsePlan,
      hasPriorViolations: assessment.hasPriorViolations,
      breachDiscoveredAt: assessment.breachDiscoveredAt,
      breachOccurredAt: assessment.breachOccurredAt,
    });
    setCurrentStep(4);
  };

  const isSubmitting = createMutation.isPending || updateMutation.isPending;

  const displayAssessment = useMemo<(BreachAssessment & { exposure?: CalculatedExposure }) | null>(() => {
    if (selectedId && selectedAssessment) return selectedAssessment;
    return null;
  }, [selectedId, selectedAssessment]);

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div>
        <SIEMNavigation title="Regulatory Breach Impact Calculator" />
        <PageContainer className="max-w-[1600px]">
          {/* Header */}
          <div className="mb-6">
            <div className="flex items-center gap-3 mb-1">
              <div className="p-2 rounded-lg bg-red-500/20 border border-red-500/30">
                <DollarSign className="w-5 h-5 text-red-400" />
              </div>
              <h1 className="text-2xl font-bold text-foreground">Regulatory Breach Impact Calculator</h1>
            </div>
            <p className="text-muted-foreground ml-12">Estimate your regulatory fine exposure when a breach is detected</p>
          </div>

          <div className="flex gap-4">
            {/* Left panel — assessments list */}
            <div className="w-[300px] shrink-0 bg-card border border-border rounded-xl p-3">
              <div className="flex items-center justify-between mb-3">
                <h2 className="text-sm font-semibold text-foreground/80 uppercase tracking-wider">Assessments</h2>
                <Button
                  size="sm"
                  onClick={startNewAssessment}
                  className="bg-red-600 hover:bg-red-700 gap-1 h-7 text-xs"
                >
                  <Plus className="w-3 h-3" />
                  New
                </Button>
              </div>

              {assessmentsError ? (
                <div className="flex items-center justify-center h-32 text-red-400">
                  <AlertTriangle className="w-5 h-5 mr-2" />
                  Failed to load assessments.
                </div>
              ) : isLoading ? (
                <div className="flex items-center justify-center h-32 text-muted-foreground">
                  <Loader2 className="w-5 h-5 animate-spin mr-2" />
                  Loading...
                </div>
              ) : (assessments as BreachAssessment[]).length === 0 ? (
                <div className="text-center py-8 text-muted-foreground">
                  <Shield className="w-8 h-8 mx-auto mb-2 opacity-30" />
                  <p className="text-sm">No assessments yet</p>
                  <p className="text-xs mt-1">Click "New" to get started</p>
                </div>
              ) : (
                <div className="space-y-2">
                  {(assessments as BreachAssessment[]).map(a => (
                    <button
                      key={a.id}
                      onClick={() => selectAssessment(a)}
                      className={`w-full text-left p-3 rounded-lg border transition-colors ${
                        selectedId === a.id
                          ? "border-blue-500 bg-blue-500/10"
                          : "border-border bg-muted/50 hover:border-muted-foreground/50"
                      }`}
                    >
                      <div className="flex items-start justify-between gap-2 mb-1.5">
                        <p className="text-sm font-medium text-foreground leading-tight">{a.assessmentName}</p>
                        <Badge className={`text-xs shrink-0 border ${getStatusColor(a.status)}`}>
                          {a.status}
                        </Badge>
                      </div>
                      <div className="flex items-center justify-between">
                        <span className="text-xs text-muted-foreground capitalize">{a.breachType.replace(/_/g, " ")}</span>
                        <span className="text-xs font-bold text-red-400">
                          {formatCurrency(parseInt(a.totalLikelyFine || "0"))}
                        </span>
                      </div>
                      <p className="text-xs text-muted-foreground mt-1">
                        {a.createdAt && !isNaN(new Date(a.createdAt).getTime()) ? new Date(a.createdAt).toLocaleDateString() : "—"}
                      </p>
                    </button>
                  ))}
                </div>
              )}
            </div>

            {/* Right panel — workspace */}
            <div className="flex-1 min-w-0">
              {(isCreating || selectedId) ? (
                <Card>
                  <CardHeader className="pb-4">
                    {/* Step progress */}
                    <div className="flex items-center gap-0">
                      {STEPS.map((step, i) => {
                        const Icon = step.icon;
                        const isActive = currentStep === step.id;
                        const isDone = currentStep > step.id;
                        return (
                          <div key={step.id} className="flex items-center">
                            <button
                              onClick={() => setCurrentStep(step.id)}
                              className={`flex items-center gap-2 px-3 py-2 rounded-lg transition-colors ${
                                isActive
                                  ? "bg-blue-500/20 text-blue-300 border border-blue-500/30"
                                  : isDone
                                  ? "text-green-400 hover:bg-muted"
                                  : "text-muted-foreground hover:bg-muted hover:text-foreground/80"
                              }`}
                            >
                              {isDone ? (
                                <CheckCircle className="w-4 h-4 text-green-400" />
                              ) : (
                                <div className={`w-5 h-5 rounded-full flex items-center justify-center text-xs font-bold border ${
                                  isActive ? "border-blue-400 text-blue-300" : "border-gray-600 text-muted-foreground"
                                }`}>
                                  {step.id}
                                </div>
                              )}
                              <span className="text-xs font-medium hidden sm:block">{step.label}</span>
                            </button>
                            {i < STEPS.length - 1 && (
                              <ChevronRight className="w-4 h-4 text-gray-600 mx-1" />
                            )}
                          </div>
                        );
                      })}
                    </div>
                  </CardHeader>

                  <CardContent>
                    <div className="mb-6">
                      <h3 className="text-lg font-semibold text-foreground mb-1">
                        {STEPS[currentStep - 1]?.label}
                      </h3>
                      <div className="h-1 bg-muted rounded-full">
                        <div
                          className="h-full bg-gradient-to-r from-blue-500 to-red-500 rounded-full transition-all"
                          style={{ width: `${(currentStep / STEPS.length) * 100}%` }}
                        />
                      </div>
                    </div>

                    {/* Step content */}
                    {currentStep === 1 && (
                      <StepIncidentDetails form={form} onChange={handleFormChange} />
                    )}
                    {currentStep === 2 && (
                      <StepDataExposure form={form} onChange={handleFormChange} />
                    )}
                    {currentStep === 3 && (
                      <StepOrgProfile form={form} onChange={handleFormChange} />
                    )}
                    {currentStep === 4 && (
                      selectedLoading ? (
                        <div className="flex items-center justify-center h-40">
                          <Loader2 className="w-8 h-8 animate-spin text-blue-400" />
                          <span className="ml-3 text-muted-foreground">Loading assessment...</span>
                        </div>
                      ) : (
                        <StepExposureReport assessment={(displayAssessment || { ...form }) as BreachAssessment & { exposure?: CalculatedExposure }} />
                      )
                    )}

                    {/* Navigation */}
                    <div className="flex items-center justify-between mt-8 pt-4 border-t border-gray-700">
                      <Button
                        variant="outline"
                        onClick={() => setCurrentStep(prev => Math.max(1, prev - 1))}
                        disabled={currentStep === 1}
                        className="border-gray-600 text-foreground/80 hover:bg-gray-700 gap-2"
                      >
                        <ChevronLeft className="w-4 h-4" />
                        Back
                      </Button>

                      {currentStep < 4 ? (
                        <Button
                          onClick={handleSubmitStep}
                          className="bg-blue-600 hover:bg-blue-700 gap-2"
                        >
                          Next
                          <ChevronRight className="w-4 h-4" />
                        </Button>
                      ) : (
                        <Button
                          onClick={() => {
                            if (isCreating || !selectedId) {
                              createMutation.mutate(form);
                            } else {
                              updateMutation.mutate({ id: selectedId!, data: form });
                            }
                          }}
                          disabled={isSubmitting}
                          className="bg-red-600 hover:bg-red-700 gap-2"
                        >
                          {isSubmitting ? (
                            <Loader2 className="w-4 h-4 animate-spin" />
                          ) : (
                            <RefreshCw className="w-4 h-4" />
                          )}
                          {isCreating ? "Save & Calculate" : "Recalculate"}
                        </Button>
                      )}
                    </div>
                  </CardContent>
                </Card>
              ) : (
                <div className="flex flex-col items-center justify-center h-full min-h-[400px] text-center">
                  <div className="p-4 rounded-2xl bg-red-500/10 border border-red-500/20 mb-4">
                    <DollarSign className="w-12 h-12 text-red-400" />
                  </div>
                  <h3 className="text-xl font-semibold text-foreground mb-2">No Assessment Selected</h3>
                  <p className="text-muted-foreground mb-6 max-w-sm">
                    Select an existing breach assessment from the left, or create a new one to calculate your regulatory fine exposure.
                  </p>
                  <Button
                    onClick={startNewAssessment}
                    className="bg-red-600 hover:bg-red-700 gap-2"
                  >
                    <Plus className="w-4 h-4" />
                    New Breach Assessment
                  </Button>
                </div>
              )}
            </div>
          </div>
        </PageContainer>
      </div>
    </RoleGuard>
  );
}
