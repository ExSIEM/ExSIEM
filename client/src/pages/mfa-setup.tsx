import { useState, useEffect } from "react";
import { useAuth } from "@/hooks/useAuth";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { PasskeyManager } from "@/components/PasskeyManager";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { useToast } from "@/hooks/use-toast";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { apiJson } from "@/lib/queryClient";
import { isUnauthorizedError } from "@/lib/authUtils";
import { copyText } from "@/lib/copyText";
import {
  Shield,
  Smartphone,
  Key,
  Copy,
  Check,
  RefreshCw,
  ArrowLeft,
  AlertTriangle,
  QrCode,
  X,
  Users,
  ShieldAlert
} from "lucide-react";
import { Link } from "wouter";
import SIEMNavigation from "@/components/SIEMNavigation";
import { PageContainer } from "@/components/layout/PageContainer";

export default function MFASetup() {
  const { user, isLoading: authLoading } = useAuth();
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [verificationCode, setVerificationCode] = useState("");
  const [showBackupCodes, setShowBackupCodes] = useState(false);
  const [copiedCodes, setCopiedCodes] = useState(false);
  const [generatedSecret, setGeneratedSecret] = useState<{ secret: string; qrCodeUrl: string } | null>(null);
  const [backupCodes, setBackupCodes] = useState<string[] | null>(null);
  const [showEnterpriseSetup, setShowEnterpriseSetup] = useState(false);
  const [selectedProvider, setSelectedProvider] = useState("");
  const [enterpriseConfig, setEnterpriseConfig] = useState({
    clientId: "",
    clientSecret: "",
    tenantId: "",
    domain: "",
    integrationKey: "",
    secretKey: ""
  });

  // Redirect if not authenticated (wait for auth check to complete first)
  useEffect(() => {
    if (!authLoading && !user) {
      const t = setTimeout(() => {
        window.location.href = "/";
      }, 500);
      return () => clearTimeout(t);
    }
  }, [authLoading, user]);

  const { data: mfaStatus, isLoading, isError: mfaStatusError } = useQuery({
    queryKey: ["/api/auth/mfa-status"],
    retry: false,
  }) as { data?: { enabled?: boolean; hasSecret?: boolean; qrCodeUrl?: string; backupCodesCount?: number; providers?: any } | null; isLoading: boolean; isError: boolean };

  const generateSecretMutation = useMutation({
    mutationFn: async () => {
      return apiJson("/api/auth/mfa-generate", "POST");
    },
    onSuccess: (data: any) => {
      setGeneratedSecret({ secret: data.secret, qrCodeUrl: data.qrCodeUrl });
      queryClient.invalidateQueries({ queryKey: ["/api/auth/mfa-status"] });
      toast({
        title: "MFA Secret Generated",
        description: "Scan the QR code with your authenticator app",
      });
    },
    onError: (error: any) => {
      if (isUnauthorizedError(error)) {
        toast({
          title: "Unauthorized",
          description: "You are logged out. Logging in again...",
          variant: "destructive",
        });
        setTimeout(() => {
          window.location.href = "/";
        }, 500);
        return;
      }
      toast({
        title: "Error",
        description: error?.message || "Failed to generate MFA secret",
        variant: "destructive",
      });
    },
  });

  const enableMfaMutation = useMutation({
    mutationFn: async (code: string) => {
      return apiJson("/api/auth/mfa-enable", "POST", { code });
    },
    onSuccess: (data: any) => {
      setBackupCodes(data.backupCodes || null);
      setGeneratedSecret(null);
      setShowBackupCodes(true);
      queryClient.invalidateQueries({ queryKey: ["/api/auth/mfa-status"] });
      toast({
        title: "MFA Enabled",
        description: "Two-factor authentication has been enabled for your account",
      });
    },
    onError: (error: any) => {
      if (isUnauthorizedError(error)) {
        toast({
          title: "Unauthorized",
          description: "You are logged out. Logging in again...",
          variant: "destructive",
        });
        setTimeout(() => {
          window.location.href = "/";
        }, 500);
        return;
      }
      toast({
        title: "Error",
        description: error?.message || "Invalid verification code. Please try again.",
        variant: "destructive",
      });
    },
  });

  const disableMfaMutation = useMutation({
    mutationFn: async (code: string) => {
      return apiJson("/api/auth/mfa-disable", "POST", { code });
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/auth/mfa-status"] });
      toast({
        title: "MFA Disabled",
        description: "Two-factor authentication has been disabled",
      });
    },
    onError: (error: any) => {
      if (isUnauthorizedError(error)) {
        toast({
          title: "Unauthorized",
          description: "You are logged out. Logging in again...",
          variant: "destructive",
        });
        setTimeout(() => {
          window.location.href = "/";
        }, 500);
        return;
      }
      toast({
        title: "Error",
        description: error?.message || "Invalid verification code or failed to disable MFA",
        variant: "destructive",
      });
    },
  });

  const regenerateBackupCodesMutation = useMutation({
    mutationFn: async () => {
      return apiJson("/api/auth/mfa-backup-codes", "POST");
    },
    onSuccess: (data: any) => {
      setBackupCodes(data.backupCodes || null);
      setShowBackupCodes(true);
      toast({
        title: "Backup Codes Regenerated",
        description: "New backup codes have been generated. Save them securely.",
      });
    },
    onError: (error: any) => {
      toast({
        title: "Error",
        description: "Failed to regenerate backup codes",
        variant: "destructive",
      });
    },
  });

  const configureEnterpriseMfaMutation = useMutation({
    mutationFn: async (config: any) => {
      return apiJson("/api/auth/mfa-enterprise-setup", "POST", config);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/auth/mfa-status"] });
      toast({
        title: "Enterprise MFA Configured",
        description: `${selectedProvider} MFA has been configured successfully`,
      });
      setShowEnterpriseSetup(false);
    },
    onError: (error: any) => {
      toast({
        title: "Configuration Failed", 
        description: error.message || "Failed to configure enterprise MFA",
        variant: "destructive",
      });
    },
  });

  const handleEnterpriseProvider = (provider: string) => {
    setSelectedProvider(provider);
    setShowEnterpriseSetup(true);
    setEnterpriseConfig({
      clientId: "",
      clientSecret: "",
      tenantId: "",
      domain: "",
      integrationKey: "",
      secretKey: ""
    });
  };

  const handleEnterpriseSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const config = {
      provider: selectedProvider,
      ...enterpriseConfig
    };
    configureEnterpriseMfaMutation.mutate(config);
  };

  const userRole = (user as any)?.role;
  const isAdmin = userRole === "admin" || userRole === "superadmin";

  const { data: mfaPolicy } = useQuery<{ mfaRequired: boolean }>({
    queryKey: ["/api/admin/mfa-policy"],
    queryFn: () => apiJson("/api/admin/mfa-policy"),
    enabled: isAdmin,
    retry: false,
  });

  const mfaPolicyMutation = useMutation({
    mutationFn: (mfaRequired: boolean) => apiJson("/api/admin/mfa-policy", "POST", { mfaRequired }),
    onSuccess: (data: any) => {
      queryClient.invalidateQueries({ queryKey: ["/api/admin/mfa-policy"] });
      toast({
        title: data.mfaRequired ? "MFA Enforcement Enabled" : "MFA Enforcement Disabled",
        description: data.mfaRequired
          ? "All users in your organization must set up 2FA before accessing ExSIEM."
          : "MFA is now optional for users in your organization.",
      });
    },
    onError: (error: any) => {
      toast({ title: "Failed to update policy", description: error?.message, variant: "destructive" });
    },
  });

  const copyBackupCodes = async () => {
    if (!backupCodes) return;
    // Backup codes are shown once — claiming "copied" when the clipboard write
    // failed leaves the user without them at exactly the moment they lock
    // themselves out.
    if (await copyText(backupCodes.join('\n'))) {
      setCopiedCodes(true);
      setTimeout(() => setCopiedCodes(false), 2000);
      toast({
        title: "Copied",
        description: "Backup codes copied to clipboard",
      });
    } else {
      toast({
        title: "Copy failed",
        description: "Could not access the clipboard. Write the codes down from the screen before continuing.",
        variant: "destructive",
      });
    }
  };

  const handleEnableMFA = (e: React.FormEvent) => {
    e.preventDefault();
    if (verificationCode.length === 6) {
      enableMfaMutation.mutate(verificationCode);
    }
  };

  const handleDisableMFA = (e: React.FormEvent) => {
    e.preventDefault();
    if (verificationCode.length === 6) {
      disableMfaMutation.mutate(verificationCode);
    }
  };

  if (isLoading) {
    return (
      <div className="flex min-h-[60vh] items-center justify-center">
        <div className="text-center">
          <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-blue-600 mx-auto"></div>
          <p className="mt-4 text-muted-foreground dark:text-muted-foreground">Loading MFA settings...</p>
        </div>
      </div>
    );
  }

  // Fail closed on a load ERROR: do NOT fall through to the "MFA is Disabled /
  // Vulnerable" UI, which would misreport a security state that merely failed to
  // load and could prompt an unnecessary re-enrollment.
  if (mfaStatusError) {
    return (
      <div className="flex min-h-[60vh] items-center justify-center">
        <div className="text-center max-w-md px-6">
          <p className="text-red-600 dark:text-red-400 font-medium">Couldn't load your two-factor status.</p>
          <p className="mt-2 text-muted-foreground dark:text-muted-foreground">This is a temporary error — your MFA settings are unchanged. Please refresh to try again.</p>
        </div>
      </div>
    );
  }

  return (
    <div>
      {/* Header */}
      <header className="border-b border-border bg-background/80 backdrop-blur shadow-sm">
        <div className="container mx-auto px-4 py-4 flex justify-between items-center">
          <div className="flex items-center space-x-4">
            <Button variant="ghost" size="sm" onClick={() => window.history.back()}>
              <ArrowLeft className="h-4 w-4 mr-2" />
              Back to Home
            </Button>
            <div className="flex items-center space-x-2">
              <Shield className="h-8 w-8 text-green-600" />
              <h1 className="text-2xl font-bold text-foreground">
                Multi-Factor Authentication
              </h1>
            </div>
          </div>
        </div>
      </header>

      <PageContainer className="max-w-2xl">
        {/* Passkeys. Placed ABOVE the TOTP card deliberately: a passkey is the
            stronger factor of the two — phishing-resistant where a typed code is
            not — so the page should offer it first rather than as an also-ran. */}
        <Card className="mb-8">
          <CardContent className="pt-6">
            <PasskeyManager />
          </CardContent>
        </Card>

        {/* MFA Status Overview */}
        <Card className="mb-8">
          <CardHeader>
            <CardTitle className="flex items-center space-x-2">
              <Shield className="h-5 w-5" />
              <span>Security Status</span>
            </CardTitle>
            <CardDescription>
              Two-factor authentication adds an extra layer of security to your account
            </CardDescription>
          </CardHeader>
          <CardContent>
            <div className="flex items-center justify-between">
              <div className="flex items-center space-x-3">
                <div className={`w-3 h-3 rounded-full ${mfaStatus?.enabled ? 'bg-green-500' : 'bg-red-500'}`} />
                <span className="font-medium">
                  MFA is {mfaStatus?.enabled ? 'Enabled' : 'Disabled'}
                </span>
                <Badge variant={mfaStatus?.enabled ? "default" : "destructive"}>
                  {mfaStatus?.enabled ? 'Secure' : 'Vulnerable'}
                </Badge>
              </div>
              {mfaStatus?.enabled && (
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => regenerateBackupCodesMutation.mutate()}
                  disabled={regenerateBackupCodesMutation.isPending}
                >
                  <RefreshCw className="h-4 w-4 mr-2" />
                  Regenerate Backup Codes
                </Button>
              )}
            </div>
          </CardContent>
        </Card>

        {!mfaStatus?.enabled ? (
          /* Enable MFA Flow */
          <div className="space-y-6">
            {/* Enterprise MFA Options */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center space-x-2">
                  <Shield className="h-5 w-5 text-purple-600" />
                  <span>Enterprise MFA Integration</span>
                </CardTitle>
                <CardDescription>
                  Connect with your organization's existing MFA infrastructure for streamlined authentication
                </CardDescription>
              </CardHeader>
              <CardContent>
                <div className="grid md:grid-cols-3 gap-4">
                  <Card 
                    className="p-4 border border-orange-200 hover:border-orange-400 cursor-pointer transition-colors"
                    onClick={() => handleEnterpriseProvider("okta")}
                    data-testid="card-okta-mfa"
                  >
                    <div className="text-center space-y-2">
                      <div className="w-12 h-12 bg-orange-100 dark:bg-orange-900/20 rounded-lg flex items-center justify-center mx-auto">
                        <Shield className="h-6 w-6 text-orange-600" />
                      </div>
                      <h3 className="font-semibold">Okta Verify</h3>
                      <p className="text-sm text-muted-foreground dark:text-muted-foreground">
                        Push notifications, TOTP, and adaptive MFA with ThreatInsight protection
                      </p>
                      <Badge variant="outline" className="text-xs">OAuth 2.0 + OIDC</Badge>
                    </div>
                  </Card>
                  
                  <Card 
                    className="p-4 border border-blue-200 hover:border-blue-400 cursor-pointer transition-colors"
                    onClick={() => handleEnterpriseProvider("duo")}
                    data-testid="card-duo-mfa"
                  >
                    <div className="text-center space-y-2">
                      <div className="w-12 h-12 bg-blue-100 dark:bg-blue-900/20 rounded-lg flex items-center justify-center mx-auto">
                        <Smartphone className="h-6 w-6 text-blue-600" />
                      </div>
                      <h3 className="font-semibold">Cisco Duo</h3>
                      <p className="text-sm text-muted-foreground dark:text-muted-foreground">
                        Phishing-resistant 2FA with device trust and SSO integration
                      </p>
                      <Badge variant="outline" className="text-xs">Web SDK v4</Badge>
                    </div>
                  </Card>
                  
                  <Card 
                    className="p-4 border border-green-200 hover:border-green-400 cursor-pointer transition-colors"
                    onClick={() => handleEnterpriseProvider("azure")}
                    data-testid="card-azure-mfa"
                  >
                    <div className="text-center space-y-2">
                      <div className="w-12 h-12 bg-green-100 dark:bg-green-900/20 rounded-lg flex items-center justify-center mx-auto">
                        <Key className="h-6 w-6 text-green-600" />
                      </div>
                      <h3 className="font-semibold">Azure AD MFA</h3>
                      <p className="text-sm text-muted-foreground dark:text-muted-foreground">
                        Microsoft Graph API integration with conditional access policies
                      </p>
                      <Badge variant="outline" className="text-xs">Graph API</Badge>
                    </div>
                  </Card>
                </div>
                <div className="mt-4 p-3 bg-blue-50 dark:bg-blue-900/20 rounded-lg border border-blue-200 dark:border-blue-800">
                  <div className="flex items-start space-x-2">
                    <Shield className="h-4 w-4 text-blue-600 mt-0.5" />
                    <div className="text-sm">
                      <p className="font-medium text-blue-800 dark:text-blue-200">Enterprise MFA Integration</p>
                      <p className="text-blue-700 dark:text-blue-300">
                        Click any provider above to configure your enterprise MFA credentials and enable seamless authentication.
                      </p>
                    </div>
                  </div>
                </div>
              </CardContent>
            </Card>

            {!mfaStatus?.hasSecret && !generatedSecret ? (
              /* Step 1: Generate Secret */
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center space-x-2">
                    <Smartphone className="h-5 w-5" />
                    <span>Standard TOTP Setup</span>
                  </CardTitle>
                  <CardDescription>
                    Generate a secret key to connect your authenticator app (works with all TOTP-compatible apps)
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="space-y-4">
                    <div className="grid md:grid-cols-2 gap-4 mb-4">
                      <div className="bg-blue-50 dark:bg-blue-900/20 p-4 rounded-lg">
                        <h4 className="font-medium text-blue-900 dark:text-blue-100 mb-2">
                          Standard TOTP Apps:
                        </h4>
                        <ul className="text-sm text-blue-700 dark:text-blue-200 space-y-1">
                          <li>• Google Authenticator</li>
                          <li>• Microsoft Authenticator</li>
                          <li>• Authy</li>
                          <li>• 1Password</li>
                        </ul>
                      </div>
                      <div className="bg-emerald-50 dark:bg-emerald-900/20 p-4 rounded-lg">
                        <h4 className="font-medium text-emerald-900 dark:text-emerald-100 mb-2">
                          Enterprise Solutions:
                        </h4>
                        <ul className="text-sm text-emerald-700 dark:text-emerald-200 space-y-1">
                          <li>• Okta Verify (Push + TOTP)</li>
                          <li>• Cisco Duo Security</li>
                          <li>• Azure AD MFA</li>
                          <li>• RSA SecurID</li>
                        </ul>
                      </div>
                    </div>
                    <Button
                      onClick={() => generateSecretMutation.mutate()}
                      disabled={generateSecretMutation.isPending}
                      className="w-full"
                    >
                      {generateSecretMutation.isPending ? (
                        <>
                          <RefreshCw className="h-4 w-4 mr-2 animate-spin" />
                          Generating...
                        </>
                      ) : (
                        <>
                          <Key className="h-4 w-4 mr-2" />
                          Generate Secret Key
                        </>
                      )}
                    </Button>
                  </div>
                </CardContent>
              </Card>
            ) : (
              /* Step 2: Scan QR Code and Verify */
              <div className="space-y-6">
                <Card>
                  <CardHeader>
                    <CardTitle className="flex items-center space-x-2">
                      <QrCode className="h-5 w-5" />
                      <span>Step 2: Scan QR Code</span>
                    </CardTitle>
                    <CardDescription>
                      Scan this QR code with your authenticator app
                    </CardDescription>
                  </CardHeader>
                  <CardContent>
                    <div className="text-center space-y-4">
                      {(generatedSecret?.qrCodeUrl || mfaStatus?.qrCodeUrl) && (
                        <div className="bg-zinc-50 p-4 rounded-lg inline-block">
                          <img
                            src={generatedSecret?.qrCodeUrl || mfaStatus?.qrCodeUrl}
                            alt="MFA QR Code"
                            className="w-48 h-48 mx-auto"
                          />
                        </div>
                      )}
                      <div className="bg-muted p-3 rounded-lg">
                        <p className="text-sm text-muted-foreground dark:text-muted-foreground mb-2">
                          Manual Entry Code:
                        </p>
                        <code className="text-sm font-mono bg-muted px-2 py-1 rounded break-all">
                          {generatedSecret?.secret || "—"}
                        </code>
                      </div>
                    </div>
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader>
                    <CardTitle className="flex items-center space-x-2">
                      <Smartphone className="h-5 w-5" />
                      <span>Step 3: Verify Setup</span>
                    </CardTitle>
                    <CardDescription>
                      Enter the 6-digit code from your authenticator app
                    </CardDescription>
                  </CardHeader>
                  <CardContent>
                    <form onSubmit={handleEnableMFA} className="space-y-4">
                      <div>
                        <Label htmlFor="code">Verification Code</Label>
                        <Input
                          id="code"
                          type="text"
                          maxLength={6}
                          value={verificationCode}
                          onChange={(e) => setVerificationCode(e.target.value.replace(/\D/g, ''))}
                          placeholder="000000"
                          className="text-center text-lg tracking-widest"
                          required
                        />
                      </div>
                      <Button
                        type="submit"
                        disabled={verificationCode.length !== 6 || enableMfaMutation.isPending}
                        className="w-full"
                      >
                        {enableMfaMutation.isPending ? "Verifying..." : "Enable MFA"}
                      </Button>
                    </form>
                  </CardContent>
                </Card>
              </div>
            )}
          </div>
        ) : (
          /* MFA Already Enabled */
          <div className="space-y-6">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center space-x-2 text-green-600">
                  <Check className="h-5 w-5" />
                  <span>MFA is Active</span>
                </CardTitle>
                <CardDescription>
                  Your account is protected with two-factor authentication
                </CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  <div className="grid md:grid-cols-2 gap-4">
                    <div className="bg-green-50 dark:bg-green-900/20 p-4 rounded-lg">
                      <h4 className="font-medium text-green-900 dark:text-green-100 mb-2">
                        Security Benefits:
                      </h4>
                      <ul className="text-sm text-green-700 dark:text-green-200 space-y-1">
                        <li>• Protection against password breaches</li>
                        <li>• Secure access to sensitive security data</li>
                        <li>• Compliance with security best practices</li>
                        <li>• Phishing attack prevention</li>
                      </ul>
                    </div>
                    <div className="bg-blue-50 dark:bg-blue-900/20 p-4 rounded-lg">
                      <h4 className="font-medium text-blue-900 dark:text-blue-100 mb-2">
                        Enterprise Integration:
                      </h4>
                      <ul className="text-sm text-blue-700 dark:text-blue-200 space-y-1">
                        <li>• Compatible with Okta, Duo, Azure AD</li>
                        <li>• SSO and directory sync support</li>
                        <li>• Conditional access policies</li>
                        <li>• Centralized user management</li>
                      </ul>
                    </div>
                  </div>

                  <div className="border-t pt-4">
                    <h4 className="font-medium mb-3">Disable MFA</h4>
                    <form onSubmit={handleDisableMFA} className="space-y-3">
                      <div>
                        <Label htmlFor="disableCode">Enter verification code to disable</Label>
                        <Input
                          id="disableCode"
                          type="text"
                          maxLength={6}
                          value={verificationCode}
                          onChange={(e) => setVerificationCode(e.target.value.replace(/\D/g, ''))}
                          placeholder="000000"
                          className="text-center"
                        />
                      </div>
                      <Button
                        type="submit"
                        variant="destructive"
                        disabled={verificationCode.length !== 6 || disableMfaMutation.isPending}
                        className="w-full"
                      >
                        {disableMfaMutation.isPending ? "Disabling..." : "Disable MFA"}
                      </Button>
                    </form>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>
        )}

        {/* Enterprise MFA Setup Dialog */}
        <Dialog open={showEnterpriseSetup} onOpenChange={setShowEnterpriseSetup}>
          <DialogContent className="max-w-2xl" data-testid="dialog-enterprise-mfa">
            <DialogHeader>
              <DialogTitle className="flex items-center space-x-2">
                {selectedProvider === "okta" && <Shield className="h-5 w-5 text-orange-600" />}
                {selectedProvider === "duo" && <Smartphone className="h-5 w-5 text-blue-600" />}
                {selectedProvider === "azure" && <Key className="h-5 w-5 text-green-600" />}
                <span>Configure {selectedProvider === "okta" ? "Okta Verify" : selectedProvider === "duo" ? "Cisco Duo" : "Azure AD"} MFA</span>
              </DialogTitle>
            </DialogHeader>
            
            <form onSubmit={handleEnterpriseSubmit} className="space-y-6">
              {selectedProvider === "okta" && (
                <div className="space-y-4">
                  <div className="bg-orange-50 dark:bg-orange-900/20 p-4 rounded-lg">
                    <h4 className="font-medium text-orange-900 dark:text-orange-100 mb-2">Okta Configuration</h4>
                    <p className="text-sm text-orange-700 dark:text-orange-300">
                      Enter your Okta domain and OAuth application credentials to enable Okta Verify authentication.
                    </p>
                  </div>
                  
                  <div>
                    <Label htmlFor="oktaDomain">Okta Domain *</Label>
                    <Input
                      id="oktaDomain"
                      value={enterpriseConfig.domain}
                      onChange={(e) => setEnterpriseConfig({...enterpriseConfig, domain: e.target.value})}
                      placeholder="your-company.okta.com"
                      required
                      data-testid="input-okta-domain"
                    />
                  </div>
                  
                  <div>
                    <Label htmlFor="oktaClientId">Client ID *</Label>
                    <Input
                      id="oktaClientId"
                      value={enterpriseConfig.clientId}
                      onChange={(e) => setEnterpriseConfig({...enterpriseConfig, clientId: e.target.value})}
                      placeholder="0oa1234567890abcdef"
                      required
                      data-testid="input-okta-client-id"
                    />
                  </div>
                  
                  <div>
                    <Label htmlFor="oktaClientSecret">Client Secret *</Label>
                    <Input
                      id="oktaClientSecret"
                      type="password"
                      value={enterpriseConfig.clientSecret}
                      onChange={(e) => setEnterpriseConfig({...enterpriseConfig, clientSecret: e.target.value})}
                      placeholder="Enter client secret"
                      required
                      data-testid="input-okta-client-secret"
                    />
                  </div>
                </div>
              )}

              {selectedProvider === "duo" && (
                <div className="space-y-4">
                  <div className="bg-blue-50 dark:bg-blue-900/20 p-4 rounded-lg">
                    <h4 className="font-medium text-blue-900 dark:text-blue-100 mb-2">Cisco Duo Configuration</h4>
                    <p className="text-sm text-blue-700 dark:text-blue-300">
                      Configure your Duo integration and secret keys for secure two-factor authentication.
                    </p>
                  </div>
                  
                  <div>
                    <Label htmlFor="duoIntegrationKey">Integration Key *</Label>
                    <Input
                      id="duoIntegrationKey"
                      value={enterpriseConfig.integrationKey}
                      onChange={(e) => setEnterpriseConfig({...enterpriseConfig, integrationKey: e.target.value})}
                      placeholder="DIXXXXXXXXXXXXXXXXXX"
                      required
                      data-testid="input-duo-integration-key"
                    />
                  </div>
                  
                  <div>
                    <Label htmlFor="duoSecretKey">Secret Key *</Label>
                    <Input
                      id="duoSecretKey"
                      type="password"
                      value={enterpriseConfig.secretKey}
                      onChange={(e) => setEnterpriseConfig({...enterpriseConfig, secretKey: e.target.value})}
                      placeholder="Enter secret key"
                      required
                      data-testid="input-duo-secret-key"
                    />
                  </div>
                  
                  <div>
                    <Label htmlFor="duoDomain">API Hostname *</Label>
                    <Input
                      id="duoDomain"
                      value={enterpriseConfig.domain}
                      onChange={(e) => setEnterpriseConfig({...enterpriseConfig, domain: e.target.value})}
                      placeholder="api-xxxxxxxx.duosecurity.com"
                      required
                      data-testid="input-duo-domain"
                    />
                  </div>
                </div>
              )}

              {selectedProvider === "azure" && (
                <div className="space-y-4">
                  <div className="bg-green-50 dark:bg-green-900/20 p-4 rounded-lg">
                    <h4 className="font-medium text-green-900 dark:text-green-100 mb-2">Azure AD Configuration</h4>
                    <p className="text-sm text-green-700 dark:text-green-300">
                      Connect to Microsoft Graph API using your Azure AD application registration details.
                    </p>
                  </div>
                  
                  <div>
                    <Label htmlFor="azureTenantId">Tenant ID *</Label>
                    <Input
                      id="azureTenantId"
                      value={enterpriseConfig.tenantId}
                      onChange={(e) => setEnterpriseConfig({...enterpriseConfig, tenantId: e.target.value})}
                      placeholder="12345678-1234-1234-1234-123456789012"
                      required
                      data-testid="input-azure-tenant-id"
                    />
                  </div>
                  
                  <div>
                    <Label htmlFor="azureClientId">Application (Client) ID *</Label>
                    <Input
                      id="azureClientId"
                      value={enterpriseConfig.clientId}
                      onChange={(e) => setEnterpriseConfig({...enterpriseConfig, clientId: e.target.value})}
                      placeholder="12345678-1234-1234-1234-123456789012"
                      required
                      data-testid="input-azure-client-id"
                    />
                  </div>
                  
                  <div>
                    <Label htmlFor="azureClientSecret">Client Secret *</Label>
                    <Input
                      id="azureClientSecret"
                      type="password"
                      value={enterpriseConfig.clientSecret}
                      onChange={(e) => setEnterpriseConfig({...enterpriseConfig, clientSecret: e.target.value})}
                      placeholder="Enter client secret value"
                      required
                      data-testid="input-azure-client-secret"
                    />
                  </div>
                </div>
              )}

              <div className="bg-muted p-4 rounded-lg">
                <div className="flex items-start space-x-2">
                  <Shield className="h-4 w-4 text-blue-600 mt-0.5" />
                  <div className="text-sm">
                    <p className="font-medium text-foreground">Security Notice</p>
                    <p className="text-foreground/80 mt-1">
                      All credentials are encrypted and stored securely. They're only used for MFA authentication requests and are never shared or exposed.
                    </p>
                  </div>
                </div>
              </div>

              <div className="flex justify-end space-x-2">
                <Button 
                  type="button" 
                  variant="outline" 
                  onClick={() => setShowEnterpriseSetup(false)}
                  data-testid="button-cancel-enterprise-mfa"
                >
                  <X className="h-4 w-4 mr-2" />
                  Cancel
                </Button>
                <Button 
                  type="submit"
                  disabled={configureEnterpriseMfaMutation.isPending}
                  data-testid="button-submit-enterprise-mfa"
                >
                  {configureEnterpriseMfaMutation.isPending ? "Configuring..." : "Configure MFA"}
                </Button>
              </div>
            </form>
          </DialogContent>
        </Dialog>

        {/* Backup Codes */}
        {backupCodes && backupCodes.length > 0 && (
          <Card className="mt-6">
            <CardHeader>
              <CardTitle className="flex items-center space-x-2">
                <Key className="h-5 w-5" />
                <span>Backup Codes</span>
              </CardTitle>
              <CardDescription>
                Save these codes in a secure location. Each can only be used once if you lose your device.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                <div className="bg-yellow-50 dark:bg-yellow-900/20 border border-yellow-200 dark:border-yellow-800 p-4 rounded-lg">
                  <div className="flex items-start space-x-2">
                    <AlertTriangle className="h-5 w-5 text-yellow-600 mt-0.5" />
                    <div>
                      <h4 className="font-medium text-yellow-800 dark:text-yellow-200">
                        Important — Save These Now
                      </h4>
                      <p className="text-sm text-yellow-700 dark:text-yellow-300 mt-1">
                        These codes will not be shown again. Each backup code can only be used once.
                      </p>
                    </div>
                  </div>
                </div>

                <div className="bg-muted p-4 rounded-lg">
                  <div className="flex justify-between items-center mb-3">
                    <h4 className="font-medium">Your Backup Codes</h4>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={copyBackupCodes}
                      className="flex items-center space-x-1"
                    >
                      {copiedCodes ? (
                        <Check className="h-4 w-4" />
                      ) : (
                        <Copy className="h-4 w-4" />
                      )}
                      <span>{copiedCodes ? 'Copied' : 'Copy All'}</span>
                    </Button>
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    {backupCodes.map((code: string) => (
                      <code
                        key={code}
                        className="block bg-background p-2 rounded border border-border text-center font-mono text-sm tracking-widest"
                      >
                        {code}
                      </code>
                    ))}
                  </div>
                </div>
              </div>
            </CardContent>
          </Card>
        )}
        {/* Admin MFA Enforcement Policy */}
        {isAdmin && (
          <Card className="border-amber-200 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/30">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-amber-800 dark:text-amber-200">
                <Users className="h-5 w-5" />
                Organization MFA Policy
              </CardTitle>
              <CardDescription className="text-amber-700 dark:text-amber-400">
                Require all users in your organization to set up two-factor authentication before accessing ExSIEM.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <div className="flex items-center justify-between">
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <ShieldAlert className={`h-4 w-4 ${mfaPolicy?.mfaRequired ? "text-green-600 dark:text-green-400" : "text-muted-foreground"}`} />
                    <span className="font-medium text-amber-900 dark:text-amber-100">
                      {mfaPolicy?.mfaRequired ? "MFA enforcement is ON" : "MFA enforcement is OFF"}
                    </span>
                  </div>
                  <p className="text-sm text-amber-700 dark:text-amber-400">
                    {mfaPolicy?.mfaRequired
                      ? "Users without 2FA will be blocked from the platform until they set it up."
                      : "2FA is optional. Users can choose to enable it themselves."}
                  </p>
                </div>
                <Switch
                  checked={mfaPolicy?.mfaRequired ?? false}
                  onCheckedChange={(checked) => mfaPolicyMutation.mutate(checked)}
                  disabled={mfaPolicyMutation.isPending}
                  className="data-[state=checked]:bg-amber-600"
                  aria-label="Require MFA for all users"
                />
              </div>
            </CardContent>
          </Card>
        )}
      </PageContainer>
    </div>
  );
}
