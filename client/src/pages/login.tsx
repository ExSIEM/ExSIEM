import { useState, useEffect } from "react";
import { useLocation } from "wouter";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Shield, Eye, EyeOff, Loader2, KeyRound, UserPlus, Lock } from "lucide-react";
import { Button } from "@/components/ui/button";
import { PasskeyButton } from "@/components/PasskeyButton";
import { SsoSignInButtons, ssoErrorMessage } from "@/components/SsoSignInButtons";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { ThemeToggle } from "@/components/ui/theme-toggle";
import { useToast } from "@/hooks/use-toast";
import { loginFailureMessage } from "@/lib/loginFailure";
import { queryClient, clearSelectedTenant } from "@/lib/queryClient";
import BrandLogo from "@/components/BrandLogo";

const loginSchema = z.object({
  email: z.string().email("Valid email required"),
  password: z.string().min(1, "Password is required"),
});

const registerSchema = z.object({
  email: z.string().email("Valid email required"),
  password: z.string().min(8, "Password must be at least 8 characters"),
  confirmPassword: z.string().min(1, "Please confirm your password"),
  firstName: z.string().optional(),
  lastName: z.string().optional(),
  // Printed to the SERVER's own console/log at first boot (never shown here,
  // never sent to any client) — proves the submitter has access to that
  // output, not merely to the same private network as the server (MEDIUM
  // #10, 2.1366.0 review: locality alone trusts the whole private address
  // space, which on a shared LAN/VPC is more than just the operator).
  bootstrapToken: z.string().min(1, "The bootstrap token from the server console/log is required"),
}).refine((d) => d.password === d.confirmPassword, {
  message: "Passwords do not match",
  path: ["confirmPassword"],
});

const mfaSchema = z.object({
  code: z.string().min(6, "Enter your 6-digit code").max(10),
});

type Step = "login" | "mfa" | "register";

export default function LoginPage() {
  const [, setLocation] = useLocation();
  const { toast } = useToast();
  const [step, setStep] = useState<Step>("login");
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirm, setShowConfirm] = useState(false);
  // A single sign-on round trip that did not end in a session comes back as
  // /login?error=sso_failed|sso_session — say so instead of showing a blank form.
  const [errorMsg, setErrorMsg] = useState(() =>
    ssoErrorMessage(typeof window !== "undefined" ? new URLSearchParams(window.location.search).get("error") : null));

  // isError matters as much as the data. When this check fails the page used to
  // fall through to the sign-in form on a brand-new install — an operator with
  // no account, no way to make one, and nothing on screen explaining it.
  const { data: setupStatus, isLoading: setupLoading, isError: setupCheckFailed } =
    useQuery<{ firstInstall: boolean }>({
      queryKey: ["/api/auth/setup-status"],
      // Keep trying while the backend finishes starting. With retry:false a
      // fresh install that was still seeding rules answered once with an error,
      // the page settled on the sign-in form, and it stayed there until someone
      // reloaded by hand — which is what "it finally showed up but took a
      // while" looks like from the operator's side. Bounded backoff, so the
      // registration form appears by itself once the server is ready.
      retry: 6,
      retryDelay: (attempt) => Math.min(1500 * 2 ** attempt, 10000),
    });

  const { data: currentUser, isLoading: authLoading } = useQuery<{ id: string } | null>({
    queryKey: ["/api/auth/user"],
    retry: false,
    staleTime: 0,
  });

  useEffect(() => {
    if (!authLoading && currentUser?.id) {
      setLocation("/");
    }
  }, [currentUser, authLoading, setLocation]);

  useEffect(() => {
    if (!setupLoading && setupStatus?.firstInstall) {
      setStep("register");
    }
  }, [setupStatus, setupLoading]);

  const loginForm = useForm<z.infer<typeof loginSchema>>({
    resolver: zodResolver(loginSchema),
    defaultValues: { email: "", password: "" },
  });

  const registerForm = useForm<z.infer<typeof registerSchema>>({
    resolver: zodResolver(registerSchema),
    defaultValues: { email: "", password: "", confirmPassword: "", firstName: "", lastName: "", bootstrapToken: "" },
  });

  const mfaForm = useForm<z.infer<typeof mfaSchema>>({
    resolver: zodResolver(mfaSchema),
    defaultValues: { code: "" },
  });

  const loginMutation = useMutation({
    mutationFn: async (data: z.infer<typeof loginSchema>) => {
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(data),
        credentials: "include",
      });
      const json = await res.json();
      if (!res.ok) throw new Error(loginFailureMessage(res.status, res.headers, json, "Login failed"));
      return json;
    },
    onSuccess: (data) => {
      setErrorMsg("");
      if (data.mfaRequired) {
        setStep("mfa");
      } else {
        clearSelectedTenant();
        queryClient.invalidateQueries({ queryKey: ["/api/auth/user"] });
        setLocation("/");
      }
    },
    onError: (err: any) => setErrorMsg(err?.message ?? "Error"),
  });

  const registerMutation = useMutation({
    mutationFn: async (data: z.infer<typeof registerSchema>) => {
      const res = await fetch("/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(data),
        credentials: "include",
      });
      const json = await res.json();
      if (!res.ok) throw new Error(loginFailureMessage(res.status, res.headers, json, "Registration failed"));
      return json;
    },
    onSuccess: () => {
      setErrorMsg("");
      toast({ title: "Admin account created", description: "Welcome to ExSIEM. Let's get you set up." });
      queryClient.invalidateQueries({ queryKey: ["/api/auth/user"] });
      // First user — redirect to onboarding wizard
      setLocation("/onboarding");
    },
    onError: (err: any) => setErrorMsg(err?.message ?? "Error"),
  });

  const mfaMutation = useMutation({
    mutationFn: async (data: z.infer<typeof mfaSchema>) => {
      const res = await fetch("/api/auth/mfa-login-verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(data),
        credentials: "include",
      });
      const json = await res.json();
      if (!res.ok) throw new Error(loginFailureMessage(res.status, res.headers, json, "Verification failed"));
      return json;
    },
    onSuccess: (data) => {
      setErrorMsg("");
      if (data.backupCodeUsed) {
        toast({
          title: "Backup code used",
          description: "One backup code has been consumed. Generate new codes when possible.",
          variant: "destructive",
        });
      }
      queryClient.invalidateQueries({ queryKey: ["/api/auth/user"] });
      setLocation("/");
    },
    onError: (err: any) => setErrorMsg(err?.message ?? "Error"),
  });

  if (setupLoading || authLoading) {
    return (
      <div className="flex items-center justify-center min-h-dvh bg-background">
        <Loader2 className="h-8 w-8 animate-spin text-cyan-600" />
      </div>
    );
  }

  return (
    <div className="min-h-dvh bg-gradient-to-br from-sidebar via-sidebar to-cyan-950 flex flex-col">
      {/* Header */}
      <header className="border-b border-white/10 px-6 py-4 flex justify-between items-center">
        <BrandLogo variant="full" size="md" />
        <ThemeToggle />
      </header>

      {/* Main */}
      <main className="flex-1 flex items-center justify-center p-6">
        <div className="w-full max-w-md space-y-6">
          {/* Login Card */}
          {step === "login" && (
            <Card className="border-sidebar-foreground/10 bg-sidebar-foreground/5 backdrop-blur-sm shadow-2xl">
              <CardHeader className="text-center pb-2">
                <div className="mx-auto mb-4 flex items-center justify-center">
                  <BrandLogo variant="full" size="xl" />
                </div>
                <CardTitle className="text-2xl font-bold text-sidebar-foreground">Sign in to ExSIEM</CardTitle>
                <CardDescription className="text-sidebar-foreground/60">
                  Enter your credentials to access the security platform
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4 pt-4">
                {/* The setup check decides whether this page offers first-admin
                    registration. While the backend is still starting (rule
                    seeding takes a while on a fresh install) that request fails
                    and the page silently fell through to this sign-in form —
                    so a new operator sat entering credentials for an account
                    that did not exist yet, with nothing on screen to say the
                    server was not ready. Say it. */}
                {setupCheckFailed && (
                  <Alert data-testid="alert-setup-unknown">
                    <AlertDescription>
                      Still starting up — the server has not finished
                      initializing, so it cannot yet tell whether this is a new
                      install. If this is a fresh install, wait a moment and
                      reload: the first-admin registration form appears on its
                      own. If it persists, check that the ExSIEM service is
                      running and the database is reachable.
                    </AlertDescription>
                  </Alert>
                )}
                {errorMsg && (
                  <Alert variant="destructive">
                    <AlertDescription>{errorMsg}</AlertDescription>
                  </Alert>
                )}
                <SsoSignInButtons />
                <form onSubmit={loginForm.handleSubmit((d) => loginMutation.mutate(d))} className="space-y-4">
                  <div className="space-y-1">
                    <Label htmlFor="email" className="text-sidebar-foreground/80">Email address</Label>
                    <Input
                      id="email"
                      type="email"
                      placeholder="admin@example.com"
                      autoComplete="email"
                      className="bg-sidebar-foreground/10 border-sidebar-foreground/20 text-sidebar-foreground placeholder:text-sidebar-foreground/40 focus:border-cyan-500"
                      {...loginForm.register("email")}
                    />
                    {loginForm.formState.errors.email && (
                      <p className="text-xs text-red-400">{loginForm.formState.errors.email.message}</p>
                    )}
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor="password" className="text-sidebar-foreground/80">Password</Label>
                    <div className="relative">
                      <Input
                        id="password"
                        type={showPassword ? "text" : "password"}
                        placeholder="••••••••"
                        autoComplete="current-password"
                        className="bg-sidebar-foreground/10 border-sidebar-foreground/20 text-sidebar-foreground placeholder:text-sidebar-foreground/40 focus:border-cyan-500 pr-10"
                        {...loginForm.register("password")}
                      />
                      <button
                        type="button"
                        className="absolute right-3 top-2.5 text-sidebar-foreground/60 hover:text-sidebar-foreground"
                        onClick={() => setShowPassword(!showPassword)}
                      >
                        {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                      </button>
                    </div>
                    {loginForm.formState.errors.password && (
                      <p className="text-xs text-red-400">{loginForm.formState.errors.password.message}</p>
                    )}
                  </div>
                  <Button
                    type="submit"
                    className="w-full bg-cyan-600 hover:bg-cyan-500 text-zinc-50 font-semibold"
                    disabled={loginMutation.isPending}
                  >
                    {loginMutation.isPending ? (
                      <><Loader2 className="mr-2 h-4 w-4 animate-spin" /> Signing in...</>
                    ) : (
                      "Sign In"
                    )}
                  </Button>
                </form>
                <PasskeyButton
                  onSignedIn={() => { window.location.href = "/"; }}
                  onError={(m) => setErrorMsg(m)}
                />
              </CardContent>
            </Card>
          )}

          {/* 2FA / MFA Verification Card */}
          {step === "mfa" && (
            <Card className="border-sidebar-foreground/10 bg-sidebar-foreground/5 backdrop-blur-sm shadow-2xl">
              <CardHeader className="text-center pb-2">
                <div className="mx-auto mb-4 w-16 h-16 bg-amber-600/20 rounded-full flex items-center justify-center">
                  <Lock className="h-8 w-8 text-amber-400" />
                </div>
                <CardTitle className="text-2xl font-bold text-sidebar-foreground">Two-Factor Authentication</CardTitle>
                <CardDescription className="text-sidebar-foreground/60">
                  Enter the 6-digit code from your authenticator app, or a backup code
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4 pt-4">
                {errorMsg && (
                  <Alert variant="destructive">
                    <AlertDescription>{errorMsg}</AlertDescription>
                  </Alert>
                )}
                <form onSubmit={mfaForm.handleSubmit((d) => mfaMutation.mutate(d))} className="space-y-4">
                  <div className="space-y-1">
                    <Label htmlFor="code" className="text-sidebar-foreground/80">Verification Code</Label>
                    <Input
                      id="code"
                      type="text"
                      placeholder="000000"
                      inputMode="numeric"
                      maxLength={10}
                      autoComplete="one-time-code"
                      className="bg-sidebar-foreground/10 border-sidebar-foreground/20 text-sidebar-foreground text-center text-xl tracking-[0.5em] placeholder:text-sidebar-foreground/40 focus:border-cyan-500"
                      {...mfaForm.register("code")}
                    />
                    {mfaForm.formState.errors.code && (
                      <p className="text-xs text-red-400">{mfaForm.formState.errors.code.message}</p>
                    )}
                  </div>
                  <Button
                    type="submit"
                    className="w-full bg-cyan-600 hover:bg-cyan-500 text-zinc-50 font-semibold"
                    disabled={mfaMutation.isPending}
                  >
                    {mfaMutation.isPending ? (
                      <><Loader2 className="mr-2 h-4 w-4 animate-spin" /> Verifying...</>
                    ) : (
                      <><KeyRound className="mr-2 h-4 w-4" /> Verify Code</>
                    )}
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    className="w-full text-sidebar-foreground/60 hover:text-sidebar-foreground"
                    onClick={() => { setStep("login"); setErrorMsg(""); mfaForm.reset(); }}
                  >
                    ← Back to login
                  </Button>
                </form>
              </CardContent>
            </Card>
          )}

          {/* First-time Setup / Register Card */}
          {step === "register" && (
            <Card className="border-sidebar-foreground/10 bg-sidebar-foreground/5 backdrop-blur-sm shadow-2xl">
              <CardHeader className="text-center pb-2">
                <div className="mx-auto mb-4 flex items-center justify-center">
                  <BrandLogo variant="full" size="xl" />
                </div>
                <CardTitle className="text-2xl font-bold text-sidebar-foreground">Initial Setup</CardTitle>
                <CardDescription className="text-sidebar-foreground/60">
                  Create the first admin account for your ExSIEM deployment
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4 pt-4">
                {errorMsg && (
                  <Alert variant="destructive">
                    <AlertDescription>{errorMsg}</AlertDescription>
                  </Alert>
                )}
                <Alert className="border-cyan-700 bg-cyan-900/30 text-cyan-200">
                  <Shield className="h-4 w-4 text-cyan-400" />
                  <AlertDescription className="ml-2 text-sm">
                    This is a first-time setup. Create your admin account to get started. You can enable 2FA after logging in.
                  </AlertDescription>
                </Alert>
                <form onSubmit={registerForm.handleSubmit((d) => registerMutation.mutate(d))} className="space-y-4">
                  <div className="space-y-1">
                    <Label htmlFor="bootstrapToken" className="text-sidebar-foreground/80">Bootstrap Token</Label>
                    <Input
                      id="bootstrapToken"
                      placeholder="From the server console/log at startup"
                      className="bg-sidebar-foreground/10 border-sidebar-foreground/20 text-sidebar-foreground placeholder:text-sidebar-foreground/40 focus:border-cyan-500 font-mono text-sm"
                      {...registerForm.register("bootstrapToken")}
                    />
                    <p className="text-xs text-sidebar-foreground/60">
                      Printed once in the server's own console/log output as "FIRST-ADMIN BOOTSTRAP TOKEN" — check there (not a browser or network tool).
                    </p>
                    {registerForm.formState.errors.bootstrapToken && (
                      <p className="text-xs text-red-400">{registerForm.formState.errors.bootstrapToken.message}</p>
                    )}
                  </div>
                  <div className="grid grid-cols-2 gap-3">
                    <div className="space-y-1">
                      <Label htmlFor="firstName" className="text-sidebar-foreground/80">First Name</Label>
                      <Input
                        id="firstName"
                        placeholder="Jane"
                        className="bg-sidebar-foreground/10 border-sidebar-foreground/20 text-sidebar-foreground placeholder:text-sidebar-foreground/40 focus:border-cyan-500"
                        {...registerForm.register("firstName")}
                      />
                    </div>
                    <div className="space-y-1">
                      <Label htmlFor="lastName" className="text-sidebar-foreground/80">Last Name</Label>
                      <Input
                        id="lastName"
                        placeholder="Smith"
                        className="bg-sidebar-foreground/10 border-sidebar-foreground/20 text-sidebar-foreground placeholder:text-sidebar-foreground/40 focus:border-cyan-500"
                        {...registerForm.register("lastName")}
                      />
                    </div>
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor="reg-email" className="text-sidebar-foreground/80">Email address</Label>
                    <Input
                      id="reg-email"
                      type="email"
                      placeholder="admin@yourcompany.com"
                      className="bg-sidebar-foreground/10 border-sidebar-foreground/20 text-sidebar-foreground placeholder:text-sidebar-foreground/40 focus:border-cyan-500"
                      {...registerForm.register("email")}
                    />
                    {registerForm.formState.errors.email && (
                      <p className="text-xs text-red-400">{registerForm.formState.errors.email.message}</p>
                    )}
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor="reg-password" className="text-sidebar-foreground/80">Password</Label>
                    <div className="relative">
                      <Input
                        id="reg-password"
                        type={showPassword ? "text" : "password"}
                        placeholder="Min. 8 characters"
                        className="bg-sidebar-foreground/10 border-sidebar-foreground/20 text-sidebar-foreground placeholder:text-sidebar-foreground/40 focus:border-cyan-500 pr-10"
                        {...registerForm.register("password")}
                      />
                      <button
                        type="button"
                        className="absolute right-3 top-2.5 text-sidebar-foreground/60 hover:text-sidebar-foreground"
                        onClick={() => setShowPassword(!showPassword)}
                      >
                        {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                      </button>
                    </div>
                    {registerForm.formState.errors.password && (
                      <p className="text-xs text-red-400">{registerForm.formState.errors.password.message}</p>
                    )}
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor="confirmPassword" className="text-sidebar-foreground/80">Confirm Password</Label>
                    <div className="relative">
                      <Input
                        id="confirmPassword"
                        type={showConfirm ? "text" : "password"}
                        placeholder="Repeat your password"
                        className="bg-sidebar-foreground/10 border-sidebar-foreground/20 text-sidebar-foreground placeholder:text-sidebar-foreground/40 focus:border-cyan-500 pr-10"
                        {...registerForm.register("confirmPassword")}
                      />
                      <button
                        type="button"
                        className="absolute right-3 top-2.5 text-sidebar-foreground/60 hover:text-sidebar-foreground"
                        onClick={() => setShowConfirm(!showConfirm)}
                      >
                        {showConfirm ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                      </button>
                    </div>
                    {registerForm.formState.errors.confirmPassword && (
                      <p className="text-xs text-red-400">{registerForm.formState.errors.confirmPassword.message}</p>
                    )}
                  </div>
                  <Button
                    type="submit"
                    className="w-full bg-green-600 hover:bg-green-500 text-zinc-50 font-semibold"
                    disabled={registerMutation.isPending}
                  >
                    {registerMutation.isPending ? (
                      <><Loader2 className="mr-2 h-4 w-4 animate-spin" /> Creating account...</>
                    ) : (
                      <><UserPlus className="mr-2 h-4 w-4" /> Create Admin Account</>
                    )}
                  </Button>
                </form>
              </CardContent>
            </Card>
          )}

          {/* Footer */}
          <p className="text-center text-sm text-sidebar-foreground/50">
            ExSIEM — Enterprise Security Intelligence Platform
          </p>
        </div>
      </main>
    </div>
  );
}
