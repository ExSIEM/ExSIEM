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
      case 3: return data.teamSize;
      case 5: return data.aiProvider;
      default: return true;
    }
  };

  const progressPercentage = progress ? 
    (progress.completedSteps?.length || 0) / ONBOARDING_STEPS.length * 100 : 0;

  if (progressError) {
    return (
      <div className="min-h-screen bg-gray-50 dark:bg-gray-900 flex items-center justify-center">
        <p className="text-red-500 text-lg">Failed to load onboarding progress. Please refresh the page.</p>
      </div>
    );
  }

  if (isLoading) {
    return (
      <div className="min-h-screen bg-gray-50 dark:bg-gray-900 flex items-center justify-center">
        <div className="text-center">
          <div className="animate-spin rounded-full h-32 w-32 border-b-2 border-blue-600 mx-auto"></div>
          <p className="mt-4 text-gray-600 dark:text-gray-300">Loading onboarding...</p>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-gray-50 dark:bg-gray-900">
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
                        : 'hover:bg-gray-50 dark:hover:bg-gray-800'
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
                        currentStep === step.id ? 'text-blue-900 dark:text-blue-100' : 'text-gray-900 dark:text-white'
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
          <Select value={data.industry || ""} onValueChange={(value) => onDataChange("industry", value)}>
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
  return (
    <div className="space-y-6">
      <div>
        <h3 className="text-lg font-semibold mb-4">Team Setup</h3>
        <p className="text-gray-600 dark:text-gray-300 mb-6">
          Configure your security analyst team and access controls.
        </p>
      </div>

      <div className="grid md:grid-cols-2 gap-6">
        <div className="space-y-2">
          <Label htmlFor="teamSize">Team Size *</Label>
          <Select value={data.teamSize || ""} onValueChange={(value) => onDataChange("teamSize", value)}>
            <SelectTrigger data-testid="select-team-size">
              <SelectValue placeholder="Select team size" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="1-5">1-5 analysts</SelectItem>
              <SelectItem value="6-15">6-15 analysts</SelectItem>
              <SelectItem value="16-30">16-30 analysts</SelectItem>
              <SelectItem value="31-50">31-50 analysts</SelectItem>
              <SelectItem value="50+">50+ analysts</SelectItem>
            </SelectContent>
          </Select>
        </div>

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

      <div className="bg-blue-50 dark:bg-blue-900/20 p-4 rounded-lg">
        <h4 className="font-medium text-blue-900 dark:text-blue-100 mb-2">Team Access Levels</h4>
        <div className="space-y-3 text-sm">
          <div className="flex justify-between">
            <span className="text-blue-800 dark:text-blue-200">Security Analysts</span>
            <span className="text-blue-600">Monitor threats, investigate incidents</span>
          </div>
          <div className="flex justify-between">
            <span className="text-blue-800 dark:text-blue-200">Senior Analysts</span>
            <span className="text-blue-600">Full threat response, configuration</span>
          </div>
          <div className="flex justify-between">
            <span className="text-blue-800 dark:text-blue-200">Administrators</span>
            <span className="text-blue-600">Platform management, user control</span>
          </div>
        </div>
      </div>
    </div>
  );
}

function NotificationStep({ data, onDataChange }: { data: any; onDataChange: (field: string, value: any) => void }) {
  return (
    <div className="space-y-6">
      <div>
        <h3 className="text-lg font-semibold mb-4">Notification Preferences</h3>
        {/*
          This said "Configure how your team receives security alerts" over four
          checkboxes that collect no recipient, no provider and no test — and are
          not applied to notification configuration at all. An administrator
          could finish the step believing alerting worked. Ticking a box here is
          a stated preference; delivery is set up on its own page, and until it
          is, nothing is sent anywhere.
        */}
        <p className="text-gray-600 dark:text-gray-300 mb-2">
          Which channels you'd like security alerts delivered through. This records a
          preference for later setup — it does not configure delivery.
        </p>
        <p className="text-sm text-amber-700 dark:text-amber-300 mb-6">
          No alert is delivered anywhere until a channel is configured and tested on{" "}
          <a href="/notifications" className="underline">Notification Channels</a>,
          where you add the recipient or provider and send a test.
        </p>
      </div>

      <div className="space-y-6">
        <div className="space-y-4">
          <h4 className="font-medium">Preferred alert channels</h4>
          {["email", "slack", "teams", "webhook"].map((channel) => (
            <div key={channel} className="flex items-center space-x-3">
              <input
                type="checkbox"
                id={channel}
                checked={data[`${channel}Enabled`] || false}
                onChange={(e) => onDataChange(`${channel}Enabled`, e.target.checked)}
                className="rounded border-gray-300"
                data-testid={`checkbox-${channel}`}
              />
              <Label htmlFor={channel} className="capitalize">{channel}</Label>
            </div>
          ))}
        </div>

        <div className="space-y-2">
          <Label htmlFor="escalationTime">Escalation Time (minutes)</Label>
          <Select value={data.escalationTime || ""} onValueChange={(value) => onDataChange("escalationTime", value)}>
            <SelectTrigger data-testid="select-escalation-time">
              <SelectValue placeholder="Select escalation time" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="5">5 minutes</SelectItem>
              <SelectItem value="15">15 minutes</SelectItem>
              <SelectItem value="30">30 minutes</SelectItem>
              <SelectItem value="60">1 hour</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </div>
    </div>
  );
}

function AIModelStep({ data, onDataChange }: { data: any; onDataChange: (field: string, value: any) => void }) {
  return (
    <div className="space-y-6">
      <div>
        <h3 className="text-lg font-semibold mb-4">AI Model Configuration</h3>
        <p className="text-gray-600 dark:text-gray-300 mb-6">
          Choose your AI threat detection models. You can configure multiple models for better accuracy.
        </p>
      </div>

      <div className="space-y-2">
        <Label htmlFor="aiProvider">Primary AI Provider *</Label>
        <Select value={data.aiProvider || ""} onValueChange={(value) => onDataChange("aiProvider", value)}>
          <SelectTrigger data-testid="select-ai-provider">
            <SelectValue placeholder="Select AI provider" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="openai">OpenAI (GPT-4)</SelectItem>
            <SelectItem value="anthropic">Anthropic (Claude)</SelectItem>
            <SelectItem value="google">Google (Gemini)</SelectItem>
            <SelectItem value="custom">Custom API Endpoint</SelectItem>
            <SelectItem value="local">Local Models</SelectItem>
          </SelectContent>
        </Select>
      </div>

      {data.aiProvider && (
        <div className="bg-green-50 dark:bg-green-900/20 p-4 rounded-lg">
          <h4 className="font-medium text-green-900 dark:text-green-100 mb-2">
            {data.aiProvider === "openai" && "OpenAI Configuration"}
            {data.aiProvider === "anthropic" && "Anthropic Configuration"}
            {data.aiProvider === "google" && "Google AI Configuration"}
            {data.aiProvider === "custom" && "Custom API Configuration"}
            {data.aiProvider === "local" && "Local Model Configuration"}
          </h4>
          <p className="text-sm text-green-800 dark:text-green-200">
            API keys and detailed configuration will be set up in the next step after onboarding.
          </p>
        </div>
      )}
    </div>
  );
}

function NetworkAssetsStep({ data, onDataChange }: { data: any; onDataChange: (field: string, value: any) => void }) {
  return (
    <div className="space-y-6">
      <div>
        <h3 className="text-lg font-semibold mb-4">Network Assets</h3>
        <p className="text-gray-600 dark:text-gray-300 mb-6">
          Set up the networks and assets this deployment will monitor (optional).
        </p>
      </div>

      <div className="space-y-4">
        <div className="space-y-2">
          <Label htmlFor="assetCount">Estimated Asset Count</Label>
          <Select value={data.assetCount || ""} onValueChange={(value) => onDataChange("assetCount", value)}>
            <SelectTrigger data-testid="select-asset-count">
              <SelectValue placeholder="Select asset range" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="1-100">1-100 assets</SelectItem>
              <SelectItem value="101-500">101-500 assets</SelectItem>
              <SelectItem value="501-1000">501-1,000 assets</SelectItem>
              <SelectItem value="1000+">1,000+ assets</SelectItem>
            </SelectContent>
          </Select>
        </div>

        <div className="space-y-4">
          <h4 className="font-medium">Asset Types</h4>
          {["servers", "workstations", "network_devices", "iot_devices"].map((type) => (
            <div key={type} className="flex items-center space-x-3">
              <input
                type="checkbox"
                id={type}
                checked={data[`${type}Enabled`] || false}
                onChange={(e) => onDataChange(`${type}Enabled`, e.target.checked)}
                className="rounded border-gray-300"
                data-testid={`checkbox-${type}`}
              />
              <Label htmlFor={type} className="capitalize">{type.replace('_', ' ')}</Label>
            </div>
          ))}
        </div>
      </div>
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

  return (
    <div className="text-center space-y-6">
      <div className="mx-auto w-24 h-24 bg-green-100 dark:bg-green-900/20 rounded-full flex items-center justify-center">
        <Rocket className="h-12 w-12 text-green-600" />
      </div>
      
      <div>
        <h3 className="text-xl font-semibold mb-2">Setup recorded</h3>
        {/*
          This used to read "Your ExSIEM platform is ready for production use" —
          unconditionally, in the same box that then listed "Start uploading
          security logs" and "Configure AI model API keys" as things still to do.
          The wizard collects an organisation profile. It does not ingest a log,
          deliver an alert, reach a model or take a backup, so it is not in a
          position to certify any of them. Say what was actually done.
        */}
        <p className="text-gray-600 dark:text-gray-300 max-w-2xl mx-auto">
          You've completed {completedSteps} of {totalSteps} setup steps
          ({Math.round(completionPercentage)}% complete). Your organisation profile is saved and
          the platform is installed. Monitoring is not live yet — the checks below are what turn
          an installed platform into one that is actually observing and able to respond.
        </p>
      </div>

      <div className="bg-amber-50 dark:bg-amber-900/20 border border-amber-200 dark:border-amber-800/50 p-6 rounded-lg text-left">
        <h4 className="font-semibold text-amber-900 dark:text-amber-100 mb-1">
          Before this is production monitoring
        </h4>
        <p className="text-sm text-amber-800/80 dark:text-amber-200/80 mb-4">
          None of these has been verified by the setup wizard. Each links to the page that can
          prove it.
        </p>
        <div className="grid md:grid-cols-2 gap-4">
          <ul className="text-sm text-amber-800 dark:text-amber-200 space-y-2">
            <li>
              • <a href="/log-sources" className="underline">Send telemetry from a real source</a>
              {" "}— a SIEM with no verified source is not observing anything
            </li>
            <li>
              • <a href="/notifications" className="underline">Configure and test alert delivery</a>
              {" "}— the preference you chose does not create a channel
            </li>
            <li>
              • <a href="/ai-models" className="underline">Add an AI model and run its test</a>
              {" "}— until one passes, AI-dependent features fall back or fail
            </li>
          </ul>
          <ul className="text-sm text-amber-800 dark:text-amber-200 space-y-2">
            <li>
              • <a href="/users" className="underline">Invite your team and enable MFA</a>
            </li>
            <li>
              • <a href="/backup-dashboard" className="underline">Take a backup and confirm it completed</a>
            </li>
            <li>
              • <a href="/system-health" className="underline">Run the system health checks</a>
              {" "}— they report what is verified, not what is configured
            </li>
          </ul>
        </div>
      </div>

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