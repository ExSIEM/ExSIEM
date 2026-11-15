import { useState, useEffect } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import { Paintbrush, Save, Eye, Loader2 } from "lucide-react";
import { RoleGuard } from "@/components/RoleGuard";
import PoweredByExsiem from "@/components/PoweredByExsiem";
import { useTheme } from "@/contexts/ThemeContext";
import { BRAND_POWERED_BY } from "@shared/brand";

interface BrandingConfig {
  companyName?: string | null;
  logoUrl?: string | null;
  logoLightUrl?: string | null;
  logoDarkUrl?: string | null;
  primaryColor?: string | null;
  accentColor?: string | null;
  customCss?: string | null;
}

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function BrandingPage({ embedded = false }: { embedded?: boolean } = {}) {
  void embedded; // this screen draws no shared page header, so there is nothing to leave out
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const { theme } = useTheme();

  const { data: branding, isLoading, isError: brandingError } = useQuery<BrandingConfig>({
    queryKey: ["/api/branding"],
    staleTime: 10 * 60 * 1000,
    retry: false,
  });

  const [form, setForm] = useState<BrandingConfig>({
    companyName: "",
    logoUrl: "",
    logoLightUrl: "",
    logoDarkUrl: "",
    primaryColor: "#3b82f6",
    accentColor: "#10b981",
    customCss: "",
  });

  useEffect(() => {
    if (branding) {
      setForm({
        companyName: branding.companyName ?? "",
        logoUrl: branding.logoUrl ?? "",
        logoLightUrl: branding.logoLightUrl ?? "",
        logoDarkUrl: branding.logoDarkUrl ?? "",
        primaryColor: branding.primaryColor ?? "#3b82f6",
        accentColor: branding.accentColor ?? "#10b981",
        customCss: branding.customCss ?? "",
      });
    }
  }, [branding]);

  const saveMutation = useMutation({
    mutationFn: (data: BrandingConfig) => apiJson("/api/branding", "POST", data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/branding"] });
      toast({ title: "Branding saved", description: "Your branding settings have been updated." });
    },
    onError: (e: unknown) => {
      toast({
        title: "Save failed",
        description: e instanceof Error ? e.message : "Failed to save branding settings.",
        variant: "destructive",
      });
    },
  });

  const handleChange = (field: keyof BrandingConfig, value: string) => {
    setForm((prev) => ({ ...prev, [field]: value }));
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    saveMutation.mutate(form);
  };

  if (brandingError) {
    return (
      <div className="text-center py-8 text-red-500">
        <p>Failed to load branding config. Please refresh the page.</p>
      </div>
    );
  }

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-64">
        <Loader2 className="h-8 w-8 animate-spin text-sky-400" />
      </div>
    );
  }

  return (
    <RoleGuard minimum="admin" fallback="page">
      <div className="p-6">
        <div className="max-w-4xl mx-auto space-y-6">
          {/* Header */}
          <div className="flex items-center gap-3">
            <Paintbrush className="h-6 w-6 text-sky-400" />
            <div>
              <h1 className="text-xl font-bold text-foreground">Branding Settings</h1>
              <p className="text-sm text-gray-500 dark:text-gray-400">
                Put your logo, name and colours on your tenant's console
              </p>
            </div>
          </div>

          {/* Co-branding, said up front: what a rebrand changes and what it does not. */}
          <div
            className="flex items-start gap-3 rounded-md border border-sky-500/30 bg-sky-500/5 px-4 py-3 text-sm text-foreground/90"
            data-testid="branding-attribution-notice"
          >
            <PoweredByExsiem collapsed surface={theme} sample />
            <p>
              Your logo and name replace ours at the top of the sidebar, and your colours apply across the console.
              The small <strong>"{BRAND_POWERED_BY}"</strong> mark at the foot of the sidebar always stays — for every
              user, on every page. Custom CSS that hides, covers or restyles it is not applied: the console removes it
              (your logo, name and colours stay) and tells administrators why. CSS that names the mark is refused
              when you save.
            </p>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Settings Form */}
            <div className="space-y-6">
              <form onSubmit={handleSubmit} className="space-y-6">
                <Card>
                  <CardHeader>
                    <CardTitle className="text-base">Identity</CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-4">
                    <div className="space-y-2">
                      <Label htmlFor="companyName">Company Name</Label>
                      <Input
                        id="companyName"
                        placeholder="ExSIEM"
                        value={form.companyName ?? ""}
                        onChange={(e) => handleChange("companyName", e.target.value)}
                      />
                      <p className="text-xs text-gray-500 dark:text-gray-400">
                        Shown in the sidebar when no logo is set
                      </p>
                    </div>

                    <div className="space-y-2">
                      <Label htmlFor="logoUrl">Logo URL</Label>
                      <Input
                        id="logoUrl"
                        type="url"
                        placeholder="https://example.com/logo.png"
                        value={form.logoUrl ?? ""}
                        onChange={(e) => handleChange("logoUrl", e.target.value)}
                      />
                      <p className="text-xs text-gray-500 dark:text-gray-400">
                        Primary logo displayed in the sidebar header
                      </p>
                    </div>

                    <div className="space-y-2">
                      <Label htmlFor="logoLightUrl">Logo URL (Light theme)</Label>
                      <Input
                        id="logoLightUrl"
                        type="url"
                        placeholder="https://example.com/logo-light.png"
                        value={form.logoLightUrl ?? ""}
                        onChange={(e) => handleChange("logoLightUrl", e.target.value)}
                      />
                    </div>

                    <div className="space-y-2">
                      <Label htmlFor="logoDarkUrl">Logo URL (Dark theme)</Label>
                      <Input
                        id="logoDarkUrl"
                        type="url"
                        placeholder="https://example.com/logo-dark.png"
                        value={form.logoDarkUrl ?? ""}
                        onChange={(e) => handleChange("logoDarkUrl", e.target.value)}
                      />
                    </div>
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader>
                    <CardTitle className="text-base">Colors</CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-4">
                    <div className="space-y-2">
                      <Label htmlFor="primaryColor">Primary Color</Label>
                      <div className="flex items-center gap-3">
                        <input
                          id="primaryColor"
                          type="color"
                          className="h-9 w-16 cursor-pointer rounded border border-gray-200 dark:border-gray-700 bg-transparent"
                          value={form.primaryColor ?? "#3b82f6"}
                          onChange={(e) => handleChange("primaryColor", e.target.value)}
                        />
                        <Input
                          className="flex-1 font-mono"
                          placeholder="#3b82f6"
                          value={form.primaryColor ?? ""}
                          onChange={(e) => handleChange("primaryColor", e.target.value)}
                        />
                      </div>
                      <p className="text-xs text-gray-500 dark:text-gray-400">
                        Applied as --brand-primary CSS variable
                      </p>
                    </div>

                    <div className="space-y-2">
                      <Label htmlFor="accentColor">Accent Color</Label>
                      <div className="flex items-center gap-3">
                        <input
                          id="accentColor"
                          type="color"
                          className="h-9 w-16 cursor-pointer rounded border border-gray-200 dark:border-gray-700 bg-transparent"
                          value={form.accentColor ?? "#10b981"}
                          onChange={(e) => handleChange("accentColor", e.target.value)}
                        />
                        <Input
                          className="flex-1 font-mono"
                          placeholder="#10b981"
                          value={form.accentColor ?? ""}
                          onChange={(e) => handleChange("accentColor", e.target.value)}
                        />
                      </div>
                      <p className="text-xs text-gray-500 dark:text-gray-400">
                        Applied as --brand-accent CSS variable
                      </p>
                    </div>
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader>
                    <CardTitle className="text-base">Custom CSS</CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-2">
                    <Label htmlFor="customCss">CSS Overrides</Label>
                    <Textarea
                      id="customCss"
                      placeholder=":root { --sidebar-bg: #0a0f1e; }"
                      className="font-mono text-xs min-h-[120px]"
                      value={form.customCss ?? ""}
                      onChange={(e) => handleChange("customCss", e.target.value)}
                    />
                    <p className="text-xs text-gray-500 dark:text-gray-400">
                      Applied to every page of your console while users are signed in. CSS that hides or covers
                      the "{BRAND_POWERED_BY}" mark is not applied.
                    </p>
                  </CardContent>
                </Card>

                <Button
                  type="submit"
                  disabled={saveMutation.isPending}
                  className="w-full"
                >
                  {saveMutation.isPending ? (
                    <>
                      <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                      Saving…
                    </>
                  ) : (
                    <>
                      <Save className="h-4 w-4 mr-2" />
                      Save Branding
                    </>
                  )}
                </Button>
              </form>
            </div>

            {/* Live Preview */}
            <div className="space-y-6">
              <Card>
                <CardHeader>
                  <CardTitle className="text-base flex items-center gap-2">
                    <Eye className="h-4 w-4" />
                    Preview
                  </CardTitle>
                </CardHeader>
                <CardContent className="space-y-4">
                  {/* Logo preview */}
                  <div className="space-y-2">
                    <p className="text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">
                      Sidebar Logo
                    </p>
                    <div className="flex items-center h-12 px-4 gap-2 rounded bg-sidebar border border-sidebar-border">
                      {form.logoUrl ? (
                        <img
                          src={form.logoUrl}
                          alt={form.companyName ?? "Logo"}
                          className="h-8 w-auto max-w-[140px] object-contain"
                          onError={(e) => {
                            (e.target as HTMLImageElement).style.display = "none";
                          }}
                        />
                      ) : (
                        <>
                          <div
                            className="h-5 w-5 rounded-sm flex items-center justify-center shrink-0"
                            style={{ backgroundColor: form.primaryColor ?? "#3b82f6" }}
                          >
                            <span className="text-zinc-50 text-[8px] font-bold">
                              {(form.companyName?.trim() || "E").charAt(0).toUpperCase()}
                            </span>
                          </div>
                          <span
                            className="text-sm font-bold tracking-wider"
                            style={{ color: form.primaryColor ?? "#3b82f6" }}
                          >
                            {form.companyName ? form.companyName.toUpperCase() : "EXSIEM"}
                          </span>
                          <span className="ml-1 text-[10px] font-mono text-slate-500 dark:text-slate-400">v{__APP_VERSION__}</span>
                        </>
                      )}
                    </div>
                  </div>

                  {/* The foot of the sidebar: the mark that stays. */}
                  <div className="space-y-2">
                    <p className="text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">
                      Sidebar Footer (always shown)
                    </p>
                    <div className="flex items-center justify-center h-12 rounded bg-sidebar border border-sidebar-border">
                      <PoweredByExsiem collapsed={false} surface="dark" sample />
                    </div>
                  </div>

                  {/* Color swatches */}
                  <div className="space-y-2">
                    <p className="text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">
                      Color Palette
                    </p>
                    <div className="flex gap-3">
                      <div className="space-y-1">
                        <div
                          className="h-10 w-20 rounded border border-white/10"
                          style={{ backgroundColor: form.primaryColor ?? "#3b82f6" }}
                        />
                        <p className="text-[10px] text-gray-500 dark:text-gray-400 font-mono text-center">
                          Primary
                        </p>
                        <p className="text-[10px] text-gray-400 dark:text-gray-500 font-mono text-center">
                          {form.primaryColor ?? "#3b82f6"}
                        </p>
                      </div>
                      <div className="space-y-1">
                        <div
                          className="h-10 w-20 rounded border border-white/10"
                          style={{ backgroundColor: form.accentColor ?? "#10b981" }}
                        />
                        <p className="text-[10px] text-gray-500 dark:text-gray-400 font-mono text-center">
                          Accent
                        </p>
                        <p className="text-[10px] text-gray-400 dark:text-gray-500 font-mono text-center">
                          {form.accentColor ?? "#10b981"}
                        </p>
                      </div>
                    </div>
                  </div>

                  {/* Sample UI elements */}
                  <div className="space-y-2">
                    <p className="text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">
                      UI Samples
                    </p>
                    <div className="flex flex-wrap gap-2">
                      <button
                        type="button"
                        onClick={() => toast({ title: "Preview only", description: "Live preview of your primary color — nothing is saved." })}
                        className="px-3 py-1.5 rounded text-xs font-medium text-zinc-50 transition-opacity"
                        style={{ backgroundColor: form.primaryColor ?? "#3b82f6" }}
                      >
                        Primary Button
                      </button>
                      <button
                        type="button"
                        onClick={() => toast({ title: "Preview only", description: "Live preview of your accent color — nothing is saved." })}
                        className="px-3 py-1.5 rounded text-xs font-medium text-zinc-50 transition-opacity"
                        style={{ backgroundColor: form.accentColor ?? "#10b981" }}
                      >
                        Accent Button
                      </button>
                    </div>
                    <div
                      className="flex items-center gap-2 px-2.5 py-1.5 rounded text-xs font-medium"
                      style={{
                        backgroundColor: `${form.primaryColor ?? "#3b82f6"}1a`,
                        color: form.primaryColor ?? "#3b82f6",
                      }}
                    >
                      <div
                        className="h-3 w-3 rounded-sm shrink-0"
                        style={{ backgroundColor: form.primaryColor ?? "#3b82f6" }}
                      />
                      Active nav item
                    </div>
                  </div>
                </CardContent>
              </Card>
            </div>
          </div>
        </div>
      </div>
    </RoleGuard>
  );
}
