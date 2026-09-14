import { useState, useEffect } from "react";
import { useAuth } from "@/hooks/useAuth";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Badge } from "@/components/ui/badge";
import { Progress } from "@/components/ui/progress";
import { Separator } from "@/components/ui/separator";
import { useToast } from "@/hooks/use-toast";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiJson } from "@/lib/queryClient";
import { ReadinessCard } from "@/components/ReadinessCard";
import SIEMNavigation from "@/components/SIEMNavigation";
import { 
  CheckCircle, 
  Circle, 
  ArrowRight, 
  ArrowLeft,
  Shield, 
  Building, 
  Users, 
  Bell, 
  Brain, 
  Network,
  Settings,
  Rocket,
  Loader2
} from "lucide-react";

interface OnboardingStep {
  id: number;
  title: string;
  description: string;
  icon: React.ComponentType<{ className?: string }>;
  required: boolean;
}

interface OnboardingProgress {
  id: string;
  userId: string;
  tenantId?: string;
  currentStep: number;
  totalSteps: number;
  completedSteps: number[];
  stepData: Record<string, any>;
  isCompleted: boolean;
  startedAt: string;
  completedAt?: string;
  lastActivityAt: string;
  createdAt: string;
  updatedAt: string;
}

const ONBOARDING_STEPS: OnboardingStep[] = [
  {
    id: 1,
    title: "Welcome to ExSIEM",
    description: "Get started with your cybersecurity threat intelligence platform",
    icon: Shield,
    required: true,
  },
  {
    id: 2,
    title: "Company Information", 
    description: "Tell us about your organization",
    icon: Building,
    required: true,
  },
  {
    id: 3,
    title: "Team Setup",
    description: "Configure your security analysts and roles",
    icon: Users,
    required: true,
  },
  {
    id: 4,
    title: "Notification Preferences",
    description: "Set up alerts and notification channels",
    icon: Bell,
    required: false,
  },
  {
    id: 5,
    title: "AI Model Configuration",
    description: "Configure your threat detection AI models",
    icon: Brain,
    required: true,
  },
  {
    id: 6,
    title: "Network Assets",
    description: "Add the networks and assets you monitor",
    icon: Network,
    required: false,
  },
  {
    id: 7,
    title: "Security Policies",
    description: "Configure security rules and escalation policies",
    icon: Settings,
    required: false,
  },
  {
    id: 8,
    title: "Launch Platform",
    description: "Complete setup and start threat monitoring",
    icon: Rocket,
    required: true,
  },
];

export default function OnboardingWizard() {
  const { user } = useAuth();
  const { toast } = useToast();
  const queryClient = useQueryClient();
  
  const [currentStep, setCurrentStep] = useState(1);
  const [stepData, setStepData] = useState<Record<string, any>>({});

  // Fetch onboarding progress
  const { data: progress, isLoading, isError: progressError } = useQuery<OnboardingProgress>({
    queryKey: ["/api/onboarding/progress"],
    enabled: !!user,
  });

  // Complete step mutation
  const completeStepMutation = useMutation({
    mutationFn: async ({ stepNumber, data }: { stepNumber: number; data?: any }) => {
      return apiJson(`/api/onboarding/complete-step`, "POST", { 
        stepNumber, 
        stepData: data 
      });
    },
    onSuccess: (_, variables) => {
      // Advance to next step immediately after successful completion
      const { stepNumber } = variables;
      if (stepNumber < ONBOARDING_STEPS.length) {
        setCurrentStep(stepNumber + 1);
      }

      queryClient.invalidateQueries({ queryKey: ["/api/onboarding/progress"] });

      // The final step is completed by launching, so leaving for the dashboard
      // IS its success path — no "Step Completed" toast on a page the operator
      // is already leaving. Navigating only from here, after the completion
      // succeeded, is what makes the record say 8 of 8: the launch button used
      // to redirect on its own and the eighth step was never recorded at all.
      if (stepNumber >= ONBOARDING_STEPS.length) {
        window.location.href = "/";
        return;
      }

      toast({
        title: "Step Completed",
        description: "Your progress has been saved successfully.",
      });
    },
    onError: (error: any) => {
      toast({
        title: "Error",
        description: error?.message || "Failed to save progress. Please try again.",
        variant: "destructive",
      });
    },
  });

  // Initialize current step from progress (only on first load)
  useEffect(() => {
    if (progress && currentStep === 1) {
      setCurrentStep(progress.currentStep || 1);
      setStepData(progress.stepData || {});
    }
  }, [progress]);

  const handleStepComplete = async (stepNumber: number, data?: any) => {
    completeStepMutation.mutate({ stepNumber, data });
  };

  const handleStepDataChange = (field: string, value: any) => {
    setStepData(prev => ({
      ...prev,
      [currentStep]: {
        ...prev[currentStep],
        [field]: value,
      },
    }));
  };

  const goToStep = (stepNumber: number) => {
    if (progress?.completedSteps?.includes(stepNumber - 1) || stepNumber <= currentStep) {
      setCurrentStep(stepNumber);
    }
  };

  const getCurrentStepData = () => stepData[currentStep] || {};
  const isStepCompleted = (stepNumber: number) => progress?.completedSteps?.includes(stepNumber) || false;
  const canProceed = () => {
    const step = ONBOARDING_STEPS.find(s => s.id === currentStep);
    if (!step?.required) return true;
    
    const data = getCurrentStepData();
    switch (currentStep) {
      case 2: return data.companyName && data.industry;
      case 3: return true; // invitations are optional; the team step creates real accounts when used
      case 5: return true; // an AI model is optional; running without one is a supported, labelled mode
      default: return true;
    }
  };

  const progressPercentage = progress ? 
    (progress.completedSteps?.length || 0) / ONBOARDING_STEPS.length * 100 : 0;

  if (progressError) {
    return (
      <div className="flex min-h-[60vh] items-center justify-center">
        <p className="text-red-500 text-lg">Failed to load onboarding progress. Please refresh the page.</p>
      </div>
    );
  }

  if (isLoading) {
    return (
      <div className="flex min-h-[60vh] items-center justify-center">
        <div className="text-center">
          <div className="animate-spin rounded-full h-32 w-32 border-b-2 border-blue-600 mx-auto"></div>
          <p className="mt-4 text-gray-600 dark:text-gray-300">Loading onboarding...</p>
        </div>
      </div>
    );
  }

  return (
    <div>
      <SIEMNavigation 
        title="ExSIEM Setup" 
        icon={Shield}
        backTo="/"
      >
        <div className="flex items-center space-x-4">
          <div className="text-right">
            <p className="text-sm text-gray-600 dark:text-gray-300">
              Step {currentStep} of {ONBOARDING_STEPS.length}
            </p>
            <p className="text-xs text-gray-500 dark:text-gray-400">
              {Math.round(progressPercentage)}% Complete
            </p>
          </div>
          <div className="w-32">
            <Progress value={progressPercentage} className="h-2" />
          </div>
        </div>
      </SIEMNavigation>

      <div className="container mx-auto px-4 py-8">
        <div className="grid lg:grid-cols-4 gap-8">
          {/* Progress Sidebar */}
          <div className="lg:col-span-1">
            <Card>
              <CardHeader>
                <CardTitle className="text-lg">Setup Progress</CardTitle>
                <CardDescription>Track your onboarding journey</CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                {ONBOARDING_STEPS.map((step) => (
                  <div 
                    key={step.id}
                    className={`flex items-center space-x-3 p-3 rounded-lg cursor-pointer transition-colors ${
                      currentStep === step.id 
                        ? 'bg-blue-50 dark:bg-blue-900/20 border border-blue-200 dark:border-blue-800' 
                        : isStepCompleted(step.id)
                        ? 'bg-green-50 dark:bg-green-900/20'
                        : 'hover:bg-muted/50'
                    }`}
                    onClick={() => goToStep(step.id)}
                    data-testid={`step-${step.id}-nav`}
                  >
                    <div className="flex-shrink-0">
                      {isStepCompleted(step.id) ? (
                        <CheckCircle className="h-5 w-5 text-green-600" />
                      ) : currentStep === step.id ? (
                        <step.icon className="h-5 w-5 text-blue-600" />
                      ) : (
                        <Circle className="h-5 w-5 text-gray-400" />
                      )}
                    </div>
                    <div className="flex-1 min-w-0">
                      <p className={`text-sm font-medium ${
                        currentStep === step.id ? 'text-blue-900 dark:text-blue-100' : 'text-foreground'
                      }`}>
                        {step.title}
                      </p>
                      {step.required && (
                        <Badge variant="secondary" className="text-xs mt-1">Required</Badge>
                      )}
                    </div>
                  </div>
                ))}
              </CardContent>
            </Card>
          </div>

          {/* Main Content */}
          <div className="lg:col-span-3 space-y-6">
            <DemoDataCard />
            <StepContent 
              step={currentStep}
              data={getCurrentStepData()}
              onDataChange={handleStepDataChange}
              onComplete={handleStepComplete}
              onPrevious={() => setCurrentStep(Math.max(1, currentStep - 1))}
              canProceed={canProceed()}
              isLoading={completeStepMutation.isPending}
              progress={progress}
            />
          </div>
        </div>
      </div>
    </div>
  );
}

interface StepContentProps {
  step: number;
  data: any;
  onDataChange: (field: string, value: any) => void;
  onComplete: (stepNumber: number, data?: any) => void;
  onPrevious: () => void;
  canProceed: boolean;
  isLoading: boolean;
  progress?: OnboardingProgress;
}

// ══════════════════════════════════════════════════════════════════════════════
// DEMO DATA CARD — One click to populate ExSIEM with realistic attack scenarios
// ══════════════════════════════════════════════════════════════════════════════
function DemoDataCard() {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [seeded, setSeeded] = useState(false);

  const seedMutation = useMutation({
    mutationFn: async () => apiJson("/api/demo/seed", "POST", { scenario: "all" }),
    onSuccess: (result: any) => {
      setSeeded(true);
      // Everything, not a list of keys. Demo seeding writes logs, alerts,
      // offenses and their artifacts at once, so essentially every data product
      // in the app is now stale — dashboards, counts, MITRE coverage, the threat
      // map. This enumerated three keys and missed `/api/offenses/counts`, so
      // the first thing a new user saw after "demo data loaded" was an offense
      // list with 28 rows above four cards reading zero (B54-UX-001): the
      // product contradicting itself at the exact moment it is proving value.
      // Enumerating is what produced that, and the next data product added would
      // reintroduce it, so the seed invalidates the whole cache instead.
      // invalidateQueries() refetches the ACTIVE queries rather than dropping
      // data like clear() does, so the user mid-onboarding sees a refresh, not
      // a screen of spinners.
      queryClient.invalidateQueries();
      toast({
        title: "Demo data loaded",
        description: `${result?.totals?.logs || 0} logs, ${result?.totals?.alerts || 0} alerts, ${result?.totals?.offenses || 0} offenses created`,
      });
    },
    onError: (e: any) => toast({
      title: "Demo seed failed",
      description: e?.message || 'Operation failed',
      variant: "destructive",
    }),
  });

  if (seeded) {
    return (
      <Card className="border-green-500/40 bg-green-50/50 dark:bg-green-900/10">
        <CardContent className="p-4 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <CheckCircle className="h-5 w-5 text-green-600" />
            <div>
              <p className="font-medium text-sm">Demo data loaded successfully</p>
              <p className="text-xs text-muted-foreground">3 attack scenarios ready to explore</p>
            </div>
          </div>
          <Button size="sm" variant="outline" onClick={() => window.location.href = "/offenses"}>
            View Offenses →
          </Button>
        </CardContent>
      </Card>
    );
  }

  return (
    <Card className="border-blue-500/40 bg-blue-50/50 dark:bg-blue-900/10">
      <CardContent className="p-4">
        <div className="flex items-start gap-3">
          <Rocket className="h-5 w-5 text-blue-600 mt-0.5" />
          <div className="flex-1">
            <p className="font-medium text-sm">Want to see ExSIEM in action right now?</p>
            <p className="text-xs text-muted-foreground mt-1">
              Load 3 realistic attack scenarios (SSH brute force, ransomware, insider threat) — full attack chains with alerts, offenses, IOCs, and MITRE mapping. No setup needed.
            </p>
          </div>
          <Button
            size="sm"
            onClick={() => seedMutation.mutate()}
            disabled={seedMutation.isPending}
            data-testid="btn-load-demo"
          >
            {seedMutation.isPending ? (
              <><Loader2 className="h-4 w-4 mr-2 animate-spin" /> Loading...</>
            ) : (
              "Load Demo Data"
            )}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}

function StepContent({ step, data, onDataChange, onComplete, onPrevious, canProceed, isLoading, progress }: StepContentProps) {
  const currentStepInfo = ONBOARDING_STEPS.find(s => s.id === step);

  if (!currentStepInfo) return null;

  const handleNext = () => {
    onComplete(step, data);
  };

  const handlePrevious = () => {
    onPrevious();
  };

  const renderStepContent = () => {
    switch (step) {
      case 1:
        return <WelcomeStep data={data} />;
      case 2:
        return <CompanyInfoStep data={data} onDataChange={onDataChange} />;
      case 3:
        return <TeamSetupStep data={data} onDataChange={onDataChange} />;
      case 4:
        return <NotificationStep data={data} onDataChange={onDataChange} />;
      case 5:
        return <AIModelStep data={data} onDataChange={onDataChange} />;
      case 6:
        return <NetworkAssetsStep data={data} onDataChange={onDataChange} />;
      case 7:
        return <SecurityPoliciesStep data={data} onDataChange={onDataChange} />;
      case 8:
        // onFinish is the same completion path the footer's Launch button uses.
        // The step body carries its own "Go to Dashboard" exit, and it used to
        // redirect on its own — so an operator who left that way never recorded
        // step 8 and onboarding sat at 7 of 8 forever, which is the defect the
        // footer button was fixed for. Both exits complete.
        return <LaunchStep progress={progress} onFinish={handleNext} isLoading={isLoading} />;
      default:
        return null;
    }
  };

  return (
    <Card>
      <CardHeader>
        <div className="flex items-center space-x-3">
          <currentStepInfo.icon className="h-8 w-8 text-blue-600" />
          <div>
            <CardTitle className="text-2xl">{currentStepInfo.title}</CardTitle>
            <CardDescription className="text-base">{currentStepInfo.description}</CardDescription>
          </div>
        </div>
      </CardHeader>
      <CardContent className="space-y-6">
        {renderStepContent()}

        <Separator />

        {/* Navigation */}
        <div className="flex justify-between items-center">
          <Button 
            variant="outline" 
            onClick={handlePrevious}
            disabled={step === 1}
            data-testid="button-previous"
          >
            <ArrowLeft className="h-4 w-4 mr-2" />
            Previous
          </Button>

          <div className="flex space-x-2">
            {step < ONBOARDING_STEPS.length ? (
              <Button 
                onClick={handleNext}
                disabled={!canProceed || isLoading}
                data-testid="button-next"
              >
                {isLoading ? "Saving..." : "Next"}
                <ArrowRight className="h-4 w-4 ml-2" />
              </Button>
            ) : (
              // Launch is the completion of the LAST step, not an escape from
              // it. Redirecting on its own left the eighth step unrecorded
              // permanently — onboarding sat at 7 of 8 forever, on an account
              // that had finished it. Same handler as Next: persist, then the
              // mutation's success path navigates.
              <Button
                onClick={handleNext}
                disabled={isLoading}
                className="bg-green-600 hover:bg-green-700"
                data-testid="button-launch"
              >
                <Rocket className="h-4 w-4 mr-2" />
                {isLoading ? "Finishing setup..." : "Launch ExSIEM"}
              </Button>
            )}
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

// Individual step components
/**
 * Which deployment model the operator has already told us they are.
 *
 * The wizard was written for one customer shape — a managed security service
 * provider — and kept that framing after the operator selected a different one.
 * A Build 60 first-run engineer setting up an INTERNAL SOC picked "Enterprise
 * Security" and was still asked to set up their "MSSP business", still told the
 * wizard would connect their "first clients", and still had to answer "Number of
 * Clients" from a list whose smallest option is 1-10 — with no external clients
 * at all. There was no truthful answer available, so the field could only be
 * left blank or filled in wrongly, and either way the platform learned nothing.
 *
 * The industry select already carries the answer. This just reads it.
 */
function isServiceProvider(industry?: string): boolean {
  return industry === "mssp" || industry === "consulting";
}

function WelcomeStep({ data }: { data: any }) {
  const serviceProvider = isServiceProvider(data?.industry);
  return (
    <div className="text-center space-y-6">
      <div className="mx-auto w-24 h-24 bg-blue-100 dark:bg-blue-900/20 rounded-full flex items-center justify-center">
        <Shield className="h-12 w-12 text-blue-600" />
      </div>
      <div>
        <h3 className="text-xl font-semibold mb-2">Welcome to ExSIEM</h3>
        <p className="text-gray-600 dark:text-gray-300 max-w-2xl mx-auto">
          {serviceProvider
            ? "Let's get your managed security platform set up. This wizard will guide you through configuring your threat intelligence system, setting up your team, and connecting your first clients."
            : "Let's get your security operations platform set up. This wizard will guide you through configuring your threat intelligence system, setting up your team, and connecting your first log sources."}
          {" "}The entire process takes about 10-15 minutes.
        </p>
      </div>
      <div className="grid md:grid-cols-3 gap-4 mt-8">
        <div className="text-center">
          <div className="w-12 h-12 bg-green-100 dark:bg-green-900/20 rounded-lg mx-auto mb-2 flex items-center justify-center">
            <Shield className="h-6 w-6 text-green-600" />
          </div>
          <h4 className="font-medium">Secure</h4>
          <p className="text-sm text-gray-600 dark:text-gray-300">Enterprise-grade security</p>
        </div>
        <div className="text-center">
          <div className="w-12 h-12 bg-purple-100 dark:bg-purple-900/20 rounded-lg mx-auto mb-2 flex items-center justify-center">
            <Brain className="h-6 w-6 text-purple-600" />
          </div>
          <h4 className="font-medium">AI-Powered</h4>
          <p className="text-sm text-gray-600 dark:text-gray-300">Advanced threat detection</p>
        </div>
        <div className="text-center">
          <div className="w-12 h-12 bg-blue-100 dark:bg-blue-900/20 rounded-lg mx-auto mb-2 flex items-center justify-center">
            <Users className="h-6 w-6 text-blue-600" />
          </div>
          <h4 className="font-medium">Multi-Tenant</h4>
          <p className="text-sm text-gray-600 dark:text-gray-300">
            {serviceProvider ? "Built for MSSPs" : "Isolated business units"}
          </p>
        </div>
      </div>
    </div>
  );
}

function CompanyInfoStep({ data, onDataChange }: { data: any; onDataChange: (field: string, value: any) => void }) {
  const serviceProvider = isServiceProvider(data.industry);
  return (
    <div className="space-y-6">
      <div>
        <h3 className="text-lg font-semibold mb-4">
          {serviceProvider ? "Company Information" : "Organization Information"}
        </h3>
        <p className="text-gray-600 dark:text-gray-300 mb-6">
          {serviceProvider
            ? "Tell us about your managed security business to customize your ExSIEM experience."
            : "Tell us about your organization to customize your ExSIEM experience."}
        </p>
      </div>

      <div className="grid md:grid-cols-2 gap-6">
        <div className="space-y-2">
          <Label htmlFor="companyName">{serviceProvider ? "Company Name *" : "Organization Name *"}</Label>
          <Input
            id="companyName"
            value={data.companyName || ""}
            onChange={(e) => onDataChange("companyName", e.target.value)}
            placeholder={serviceProvider ? "e.g., SecureGuard MSSP" : "e.g., Northstar Engineering"}
            data-testid="input-company-name"
          />
        </div>

        <div className="space-y-2">
          <Label htmlFor="industry">Industry *</Label>
          <Select value={data.industry || ""} onValueChange={(value) => {
            onDataChange("industry", value);
            // The answer configures the product, not just the wizard: a single
            // organisation gets no tenant switcher and no "clients" vocabulary
            // outside this page (ADM-07). Recorded server-side, best effort.
            apiJson("/api/deployment-shape", "PUT", { shape: isServiceProvider(value) ? "mssp" : "single_org" }).catch(() => { /* surfaced on the settings page */ });
          }}>
            <SelectTrigger data-testid="select-industry">
              <SelectValue placeholder="Select industry" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="mssp">Managed Security Service Provider</SelectItem>
              <SelectItem value="consulting">Cybersecurity Consulting</SelectItem>
              <SelectItem value="enterprise">Enterprise Security</SelectItem>
              <SelectItem value="government">Government/Public Sector</SelectItem>
              <SelectItem value="other">Other</SelectItem>
            </SelectContent>
          </Select>
        </div>

        <div className="space-y-2">
          <Label htmlFor="website">Website</Label>
          <Input
            id="website"
            value={data.website || ""}
            onChange={(e) => onDataChange("website", e.target.value)}
            placeholder="https://your-company.com"
            data-testid="input-website"
          />
        </div>

        <div className="space-y-2">
          {/* The same question, asked in the operator's own terms — and, for an
              internal SOC, with an answer that is actually true of them. */}
          <Label htmlFor="clientCount">
            {serviceProvider ? "Number of Clients" : "Monitored Business Units"}
          </Label>
          <Select value={data.clientCount || ""} onValueChange={(value) => onDataChange("clientCount", value)}>
            <SelectTrigger data-testid="select-client-count">
              <SelectValue placeholder="Select range" />
            </SelectTrigger>
            <SelectContent>
              {serviceProvider ? (
                <>
                  <SelectItem value="1-10">1-10 clients</SelectItem>
                  <SelectItem value="11-25">11-25 clients</SelectItem>
                  <SelectItem value="26-50">26-50 clients</SelectItem>
                  <SelectItem value="51-100">51-100 clients</SelectItem>
                  <SelectItem value="100+">100+ clients</SelectItem>
                </>
              ) : (
                <>
                  <SelectItem value="internal-soc">Single organization — no external clients</SelectItem>
                  <SelectItem value="1-10">2-10 business units</SelectItem>
                  <SelectItem value="11-25">11-25 business units</SelectItem>
                  <SelectItem value="26-50">26-50 business units</SelectItem>
                  <SelectItem value="51-100">51-100 business units</SelectItem>
                  <SelectItem value="100+">100+ business units</SelectItem>
                </>
              )}
            </SelectContent>
          </Select>
          <p className="text-xs text-muted-foreground">
            {serviceProvider
              ? "Each client becomes an isolated tenant with its own data, rules and reporting."
              : "Each unit becomes an isolated tenant. A single-organization SOC needs only one."}
          </p>
        </div>
      </div>

      <div className="space-y-2">
        <Label htmlFor="description">{serviceProvider ? "Company Description" : "Organization Description"}</Label>
        <Textarea
          id="description"
          value={data.description || ""}
          onChange={(e) => onDataChange("description", e.target.value)}
          placeholder={serviceProvider
            ? "Brief description of your cybersecurity services..."
            : "Brief description of your organization and what this SOC protects..."}
          rows={3}
          data-testid="textarea-description"
        />
      </div>
    </div>
  );
}

function TeamSetupStep({ data, onDataChange }: { data: any; onDataChange: (field: string, value: any) => void }) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [email, setEmail] = useState("");
  const [role, setRole] = useState("analyst");
  const [firstName, setFirstName] = useState("");
  const [issued, setIssued] = useState<Array<{ email: string; role: string; emailed: boolean; temporaryPassword?: string }>>(data.invited || []);
  const { data: users } = useQuery<any[]>({ queryKey: ["/api/users"] });
  const invite = useMutation({
    mutationFn: () => apiJson("/api/onboarding/invite", "POST", { email, role, firstName: firstName || undefined }),
    onSuccess: (r: any) => {
      const next = [...issued, { email: r.email, role: r.role, emailed: !!r.emailed, temporaryPassword: r.temporaryPassword }];
      setIssued(next);
      // Only who was invited is recorded with the wizard — never the password.
      onDataChange("invited", next.map((x) => ({ email: x.email, role: x.role, emailed: x.emailed })));
      setEmail(""); setFirstName("");
      queryClient.invalidateQueries({ queryKey: ["/api/users"] });
      queryClient.invalidateQueries({ queryKey: ["/api/setup/readiness"] });
      toast({ title: r.emailed ? "Invitation emailed" : "Account created", description: r.note });
    },
    onError: (e: any) => toast({ title: "Invite failed", description: e?.message || "Could not create the account.", variant: "destructive" }),
  });
  const pending = (Array.isArray(users) ? users : []).filter((u: any) => !u.lastLoginAt);
  return (
    <div className="space-y-6">
      <div>
        <h3 className="text-lg font-semibold mb-2">Team Setup</h3>
        <p className="text-gray-600 dark:text-gray-300">
          Invite the people who will work in this platform. Each invitation creates a real account
          with a one-time temporary password — emailed when outbound email is configured, otherwise
          shown to you once to hand over. Nothing here is a preference; it is the user list.
        </p>
      </div>

      <div className="grid md:grid-cols-4 gap-3 items-end">
        <div className="space-y-1 md:col-span-2">
          <Label htmlFor="inviteEmail">Email</Label>
          <Input id="inviteEmail" type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="analyst@example.com" data-testid="input-invite-email" />
        </div>
        <div className="space-y-1">
          <Label htmlFor="inviteName">First name</Label>
          <Input id="inviteName" value={firstName} onChange={(e) => setFirstName(e.target.value)} data-testid="input-invite-name" />
        </div>
        <div className="space-y-1">
          <Label htmlFor="inviteRole">Role</Label>
          <Select value={role} onValueChange={setRole}>
            <SelectTrigger data-testid="select-invite-role"><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem value="viewer">Viewer — read only</SelectItem>
              <SelectItem value="analyst">Analyst — triage and investigate</SelectItem>
              <SelectItem value="content_developer">Content developer — rules and playbooks</SelectItem>
              <SelectItem value="admin">Administrator — platform management</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </div>
      <Button onClick={() => invite.mutate()} disabled={invite.isPending || !email.includes("@")} data-testid="btn-send-invite">
        {invite.isPending ? "Creating…" : "Invite"}
      </Button>

      {issued.length > 0 && (
        <div className="space-y-2" data-testid="invited-list">
          <h4 className="font-medium">Invited in this session</h4>
          {issued.map((u) => (
            <div key={u.email} className="rounded-md border border-border p-3 text-sm">
              <div className="flex items-center justify-between gap-2">
                <span><strong>{u.email}</strong> · {u.role}</span>
                <Badge variant={u.emailed ? "secondary" : "outline"}>{u.emailed ? "emailed" : "hand over password"}</Badge>
              </div>
              {u.temporaryPassword && (
                <p className="mt-2 text-xs text-amber-800 dark:text-amber-200">
                  Temporary password (shown once): <code className="font-mono select-all">{u.temporaryPassword}</code>
                  {" "}— give it to them securely; they should change it after signing in and enable MFA.
                </p>
              )}
            </div>
          ))}
        </div>
      )}

      {pending.length > 0 && (
        <p className="text-xs text-muted-foreground" data-testid="pending-invites">
          {pending.length} account{pending.length === 1 ? " has" : "s have"} never signed in yet: {pending.slice(0, 5).map((u: any) => u.email).join(", ")}{pending.length > 5 ? ", …" : ""}.
        </p>
      )}

      <div className="grid md:grid-cols-2 gap-6">
        <div className="space-y-2">
          <Label htmlFor="workingHours">Operating Hours</Label>
          <Select value={data.workingHours || ""} onValueChange={(value) => onDataChange("workingHours", value)}>
            <SelectTrigger data-testid="select-working-hours">
              <SelectValue placeholder="Select operating model" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="business">Business Hours (8x5)</SelectItem>
              <SelectItem value="extended">Extended Hours (12x5)</SelectItem>
              <SelectItem value="24x5">24x5 Coverage</SelectItem>
              <SelectItem value="24x7">24x7 Operations</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </div>
    </div>
  );
}

const CHANNEL_KINDS: Array<{ value: string; label: string; field: "webhookUrl" | "to"; placeholder: string }> = [
  { value: "email", label: "Email", field: "to", placeholder: "soc@example.com" },
  { value: "slack", label: "Slack incoming webhook", field: "webhookUrl", placeholder: "https://hooks.slack.com/services/…" },
  { value: "teams", label: "Microsoft Teams webhook", field: "webhookUrl", placeholder: "https://….webhook.office.com/…" },
  { value: "discord", label: "Discord webhook", field: "webhookUrl", placeholder: "https://discord.com/api/webhooks/…" },
  { value: "webhook", label: "Generic webhook (HTTPS)", field: "webhookUrl", placeholder: "https://alerts.example.com/exsiem" },
];

function NotificationStep({ data, onDataChange }: { data: any; onDataChange: (field: string, value: any) => void }) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [kind, setKind] = useState("slack");
  const [target, setTarget] = useState("");
  const [name, setName] = useState("SOC alerts");
  const [result, setResult] = useState<{ ok: boolean; message: string; channelId?: string } | null>(data.channelTest || null);
  const meta = CHANNEL_KINDS.find((k) => k.value === kind) ?? CHANNEL_KINDS[1];
  const createAndTest = useMutation({
    mutationFn: async () => {
      const config: Record<string, string> = { [meta.field]: target.trim() };
      const created: any = await apiJson("/api/notification-channels", "POST", { name: name.trim() || meta.label, type: kind, config, isEnabled: true });
      try {
        const test: any = await apiJson(`/api/notification-channels/${created.id}/test`, "POST", {});
        return { ok: true, message: test?.details?.message || "Test delivered", channelId: created.id };
      } catch (e: any) {
        return { ok: false, message: e?.message || "Test failed", channelId: created.id };
      }
    },
    onSuccess: (r) => {
      setResult(r);
      onDataChange("channelTest", r);
      queryClient.invalidateQueries({ queryKey: ["/api/notification-channels"] });
      queryClient.invalidateQueries({ queryKey: ["/api/setup/readiness"] });
      toast({ title: r.ok ? "Alert delivery verified" : "Channel created, test failed", description: r.message, variant: r.ok ? undefined : "destructive" });
    },
    onError: (e: any) => toast({ title: "Could not create the channel", description: e?.message || "Check the address and try again.", variant: "destructive" }),
  });
  return (
    <div className="space-y-6">
      <div>
        <h3 className="text-lg font-semibold mb-2">Alert Delivery</h3>
        <p className="text-gray-600 dark:text-gray-300">
          Create the channel your team is paged on and send a test through it. The platform counts
          delivery as verified only when the test actually arrives — a configured channel that has
          never delivered is not alerting.
        </p>
      </div>
      <div className="grid md:grid-cols-3 gap-3">
        <div className="space-y-1">
          <Label>Channel type</Label>
          <Select value={kind} onValueChange={(v) => { setKind(v); setTarget(""); }}>
            <SelectTrigger data-testid="select-channel-kind"><SelectValue /></SelectTrigger>
            <SelectContent>{CHANNEL_KINDS.map((k) => <SelectItem key={k.value} value={k.value}>{k.label}</SelectItem>)}</SelectContent>
          </Select>
        </div>
        <div className="space-y-1">
          <Label>Name</Label>
          <Input value={name} onChange={(e) => setName(e.target.value)} data-testid="input-channel-name" />
        </div>
        <div className="space-y-1">
          <Label>{meta.field === "to" ? "Recipient" : "Webhook URL"}</Label>
          <Input value={target} onChange={(e) => setTarget(e.target.value)} placeholder={meta.placeholder} data-testid="input-channel-target" />
        </div>
      </div>
      <Button onClick={() => createAndTest.mutate()} disabled={createAndTest.isPending || !target.trim()} data-testid="btn-create-test-channel">
        {createAndTest.isPending ? "Sending test…" : "Create channel and send a test"}
      </Button>
      {result && (
        <div className={result.ok ? "rounded-md border border-green-300 dark:border-green-800 bg-green-50 dark:bg-green-900/20 p-3 text-sm" : "rounded-md border border-red-300 dark:border-red-800 bg-red-50 dark:bg-red-900/20 p-3 text-sm"} data-testid="channel-test-result">
          {result.ok ? "Test delivered — alert delivery is verified." : `Channel saved but the test did not arrive: ${result.message}. Fix it under Notification Channels and send the test again.`}
        </div>
      )}
      <p className="text-xs text-muted-foreground">
        Email requires outbound email to be configured on the server (SENDGRID_API_KEY). Skipping this
        step is honest: the dashboard keeps showing alert delivery as unverified until a test passes.
      </p>
    </div>
  );
}

const AI_PROVIDERS: Array<{ value: string; label: string; modelType: string; endpoint?: string; needsKey: boolean; defaultModel: string }> = [
  { value: "anthropic", label: "Anthropic (Claude)", modelType: "anthropic", needsKey: true, defaultModel: "claude-sonnet-5" },
  { value: "openai", label: "OpenAI", modelType: "openai", needsKey: true, defaultModel: "gpt-4o" },
  { value: "ollama", label: "Ollama (local)", modelType: "ollama", endpoint: "http://127.0.0.1:11434", needsKey: false, defaultModel: "llama3.1" },
  { value: "custom", label: "OpenAI-compatible endpoint", modelType: "custom", needsKey: true, defaultModel: "" },
];

function AIModelStep({ data, onDataChange }: { data: any; onDataChange: (field: string, value: any) => void }) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [provider, setProvider] = useState("anthropic");
  const [modelName, setModelName] = useState(AI_PROVIDERS[0].defaultModel);
  const [endpoint, setEndpoint] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [result, setResult] = useState<{ ok: boolean; message: string } | null>(data.modelTest || null);
  const meta = AI_PROVIDERS.find((p) => p.value === provider) ?? AI_PROVIDERS[0];
  const saveAndTest = useMutation({
    mutationFn: async () => {
      const body: Record<string, unknown> = {
        name: modelName.trim(), displayName: `${meta.label} — ${modelName.trim()}`, modelType: meta.modelType,
        isEnabled: true, priority: 1,
      };
      if (meta.needsKey) body.apiKey = apiKey;
      if (endpoint.trim() || meta.endpoint) body.endpoint = endpoint.trim() || meta.endpoint;
      const created: any = await apiJson("/api/ai-models", "POST", body);
      try {
        const test: any = await apiJson(`/api/ai-models/${created.id}/test`, "POST", {});
        const ok = !!test?.success;
        return { ok, message: test?.message || (ok ? "The model answered" : "The model did not answer") };
      } catch (e: any) {
        return { ok: false, message: e?.message || "Test failed" };
      }
    },
    onSuccess: (r) => {
      setResult(r);
      onDataChange("modelTest", r);
      onDataChange("aiProvider", provider);
      queryClient.invalidateQueries({ queryKey: ["/api/ai-models"] });
      queryClient.invalidateQueries({ queryKey: ["/api/setup/readiness"] });
      toast({ title: r.ok ? "AI model verified" : "Model saved, test failed", description: r.message, variant: r.ok ? undefined : "destructive" });
    },
    onError: (e: any) => toast({ title: "Could not save the model", description: e?.message || "Check the endpoint and key.", variant: "destructive" }),
  });
  return (
    <div className="space-y-6">
      <div>
        <h3 className="text-lg font-semibold mb-2">AI Model (optional)</h3>
        <p className="text-gray-600 dark:text-gray-300">
          Add the model that writes triage narratives and answers natural-language search, and run
          its test. Without one, every AI-dependent feature falls back to a deterministic path and
          says so — that is a supported way to run.
        </p>
      </div>
      <div className="grid md:grid-cols-2 gap-3">
        <div className="space-y-1">
          <Label>Provider</Label>
          <Select value={provider} onValueChange={(v) => { setProvider(v); const m = AI_PROVIDERS.find((p) => p.value === v) ?? AI_PROVIDERS[0]; setModelName(m.defaultModel); setEndpoint(""); }}>
            <SelectTrigger data-testid="select-ai-provider"><SelectValue /></SelectTrigger>
            <SelectContent>{AI_PROVIDERS.map((p) => <SelectItem key={p.value} value={p.value}>{p.label}</SelectItem>)}</SelectContent>
          </Select>
        </div>
        <div className="space-y-1">
          <Label>Model name</Label>
          <Input value={modelName} onChange={(e) => setModelName(e.target.value)} data-testid="input-ai-model-name" />
        </div>
        {(provider === "custom" || provider === "ollama") && (
          <div className="space-y-1">
            <Label>Endpoint</Label>
            <Input value={endpoint} onChange={(e) => setEndpoint(e.target.value)} placeholder={meta.endpoint || "https://llm.example.com/v1"} data-testid="input-ai-endpoint" />
          </div>
        )}
        {meta.needsKey && (
          <div className="space-y-1">
            <Label>API key</Label>
            <Input type="password" value={apiKey} onChange={(e) => setApiKey(e.target.value)} data-testid="input-ai-key" autoComplete="off" />
          </div>
        )}
      </div>
      <Button onClick={() => saveAndTest.mutate()} disabled={saveAndTest.isPending || !modelName.trim() || (meta.needsKey && !apiKey)} data-testid="btn-save-test-model">
        {saveAndTest.isPending ? "Testing…" : "Save model and run its test"}
      </Button>
      {result && (
        <div className={result.ok ? "rounded-md border border-green-300 dark:border-green-800 bg-green-50 dark:bg-green-900/20 p-3 text-sm" : "rounded-md border border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-900/20 p-3 text-sm"} data-testid="model-test-result">
          {result.ok ? "The model answered — AI features are live." : `Saved, but the test did not pass: ${result.message}. Fix it under AI Models.`}
        </div>
      )}
    </div>
  );
}

function NetworkAssetsStep({ data, onDataChange }: { data: any; onDataChange: (field: string, value: any) => void }) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [rows, setRows] = useState<Array<{ name: string; ipAddress: string; assetType: string; criticality: string }>>([{ name: "", ipAddress: "", assetType: "server", criticality: "high" }]);
  const [created, setCreated] = useState<string[]>(data.assetsCreated || []);
  const save = useMutation({
    mutationFn: async () => {
      const done: string[] = [];
      for (const r of rows.filter((x) => x.name.trim() && x.ipAddress.trim())) {
        await apiJson("/api/network-assets", "POST", { name: r.name.trim(), ipAddress: r.ipAddress.trim(), assetType: r.assetType, criticality: r.criticality, status: "active" });
        done.push(r.name.trim());
      }
      return done;
    },
    onSuccess: (done) => {
      const next = [...created, ...done];
      setCreated(next);
      onDataChange("assetsCreated", next);
      setRows([{ name: "", ipAddress: "", assetType: "server", criticality: "high" }]);
      queryClient.invalidateQueries({ queryKey: ["/api/network-assets"] });
      toast({ title: `${done.length} asset${done.length === 1 ? "" : "s"} created`, description: "They are on the Assets page and available to rules and risk scoring." });
    },
    onError: (e: any) => toast({ title: "Asset creation failed", description: e?.message || "Check the fields.", variant: "destructive" }),
  });
  const update = (i: number, k: string, v: string) => setRows((prev) => prev.map((r, j) => (j === i ? { ...r, [k]: v } : r)));
  return (
    <div className="space-y-6">
      <div>
        <h3 className="text-lg font-semibold mb-2">Crown-jewel assets (optional)</h3>
        <p className="text-gray-600 dark:text-gray-300">
          Name the hosts that matter most. Each row becomes a real asset record used by risk
          scoring and rules — not an estimate stored with the wizard.
        </p>
      </div>
      <div className="space-y-2">
        {rows.map((r, i) => (
          <div key={i} className="grid md:grid-cols-4 gap-2">
            <Input value={r.name} onChange={(e) => update(i, "name", e.target.value)} placeholder="Name (e.g. DC01)" data-testid={`input-asset-name-${i}`} />
            <Input value={r.ipAddress} onChange={(e) => update(i, "ipAddress", e.target.value)} placeholder="IP address" data-testid={`input-asset-ip-${i}`} />
            <Select value={r.assetType} onValueChange={(v) => update(i, "assetType", v)}>
              <SelectTrigger><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="server">Server</SelectItem>
                <SelectItem value="workstation">Workstation</SelectItem>
                <SelectItem value="network_device">Network device</SelectItem>
                <SelectItem value="iot_device">IoT device</SelectItem>
              </SelectContent>
            </Select>
            <Select value={r.criticality} onValueChange={(v) => update(i, "criticality", v)}>
              <SelectTrigger><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="critical">Critical</SelectItem>
                <SelectItem value="high">High</SelectItem>
                <SelectItem value="medium">Medium</SelectItem>
                <SelectItem value="low">Low</SelectItem>
              </SelectContent>
            </Select>
          </div>
        ))}
      </div>
      <div className="flex gap-2">
        <Button variant="outline" onClick={() => setRows((p) => [...p, { name: "", ipAddress: "", assetType: "server", criticality: "high" }])} data-testid="btn-add-asset-row">Add row</Button>
        <Button onClick={() => save.mutate()} disabled={save.isPending || !rows.some((x) => x.name.trim() && x.ipAddress.trim())} data-testid="btn-save-assets">{save.isPending ? "Saving…" : "Create assets"}</Button>
      </div>
      {created.length > 0 && <p className="text-xs text-muted-foreground" data-testid="assets-created">Created: {created.join(", ")}</p>}
    </div>
  );
}

function SecurityPoliciesStep({ data, onDataChange }: { data: any; onDataChange: (field: string, value: any) => void }) {
  return (
    <div className="space-y-6">
      <div>
        <h3 className="text-lg font-semibold mb-4">Security Policies</h3>
        <p className="text-gray-600 dark:text-gray-300 mb-6">
          Configure your security rules and incident response policies (optional).
        </p>
      </div>

      <div className="space-y-6">
        <div className="space-y-2">
          <Label htmlFor="riskTolerance">Risk Tolerance</Label>
          <Select value={data.riskTolerance || ""} onValueChange={(value) => onDataChange("riskTolerance", value)}>
            <SelectTrigger data-testid="select-risk-tolerance">
              <SelectValue placeholder="Select risk tolerance" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="low">Low - High security, minimal false positives</SelectItem>
              <SelectItem value="medium">Medium - Balanced security and usability</SelectItem>
              <SelectItem value="high">High - Maximum detection, accept false positives</SelectItem>
            </SelectContent>
          </Select>
        </div>

        <div className="space-y-2">
          <Label htmlFor="complianceFramework">Compliance Framework</Label>
          <Select value={data.complianceFramework || ""} onValueChange={(value) => onDataChange("complianceFramework", value)}>
            <SelectTrigger data-testid="select-compliance">
              <SelectValue placeholder="Select compliance framework" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="iso27001">ISO 27001</SelectItem>
              <SelectItem value="nist">NIST Cybersecurity Framework</SelectItem>
              <SelectItem value="sox">SOX</SelectItem>
              <SelectItem value="hipaa">HIPAA</SelectItem>
              <SelectItem value="gdpr">GDPR</SelectItem>
              <SelectItem value="custom">Custom</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </div>
    </div>
  );
}

function LaunchStep({ progress, onFinish, isLoading }: {
  progress?: OnboardingProgress;
  onFinish: () => void;
  isLoading?: boolean;
}) {
  const completedSteps = progress?.completedSteps?.length || 0;
  const totalSteps = ONBOARDING_STEPS.length;
  const completionPercentage = (completedSteps / totalSteps) * 100;
  const { user } = useAuth();
  const mfaOff = !!user && (user as any).mfaEnabled !== true;

  return (
    <div className="text-center space-y-6">
      <div className="mx-auto w-24 h-24 bg-green-100 dark:bg-green-900/20 rounded-full flex items-center justify-center">
        <Rocket className="h-12 w-12 text-green-600" />
      </div>

      <div>
        <h3 className="text-xl font-semibold mb-2">Setup recorded</h3>
        {/*
          This used to read "Your ExSIEM platform is ready for production use" —
          unconditionally. The wizard collects an organisation profile; whether the
          platform is MONITORING is measured by the readiness model below (a real
          source delivered, a test alert arrived, a backup completed, admin MFA),
          and that is what decides the headline, not the step count.
        */}
        <p className="text-gray-600 dark:text-gray-300 max-w-2xl mx-auto">
          You've completed {completedSteps} of {totalSteps} setup steps
          ({Math.round(completionPercentage)}% complete). Your organisation profile is saved and
          the platform is installed. Whether it is actually monitoring is measured below — each
          check is verified by evidence, and links to the page that can make it true.
        </p>
      </div>

      <div className="text-left" data-testid="launch-readiness">
        <ReadinessCard />
      </div>

      {mfaOff && (
        <div className="bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800/50 p-4 rounded-lg text-left text-sm" data-testid="launch-mfa-prompt">
          <strong className="text-red-900 dark:text-red-100">Your account has no second factor.</strong>{" "}
          <span className="text-red-800/90 dark:text-red-200/90">
            This account has full control of a security platform. <a href="/mfa-setup" className="underline">Enable MFA now</a> — it takes a minute, and readiness stays red until every administrator has it.
          </span>
        </div>
      )}

      <div className="flex justify-center space-x-4">
        <Button variant="outline" onClick={() => window.open("/docs", "_blank")}>
          View Documentation
        </Button>
        <Button
          onClick={onFinish}
          disabled={isLoading}
          className="bg-green-600 hover:bg-green-700"
          data-testid="button-go-to-dashboard"
        >
          <Rocket className="h-4 w-4 mr-2" />
          {isLoading ? "Finishing setup..." : "Go to Dashboard"}
        </Button>
      </div>
    </div>
  );
}
