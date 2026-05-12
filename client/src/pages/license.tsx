import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useToast } from "@/hooks/use-toast";
import { apiRequest } from "@/lib/queryClient";
import { KeyRound, ShieldCheck, ExternalLink } from "lucide-react";

export default function LicensePage() {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [key, setKey] = useState("");

  const activateMutation = useMutation({
    mutationFn: () =>
      apiRequest("/api/license/activate", "POST", { key }).then((r) => r.json()),
    onSuccess: async (data: any) => {
      if (data.valid) {
        toast({ title: "License activated", description: "ExSIEM is now fully unlocked." });
        queryClient.invalidateQueries({ queryKey: ["/api/license/status"] });
        // Send to onboarding so admins can complete setup — the wizard has "Skip" buttons
        window.location.href = "/onboarding";
      } else {
        toast({
          title: "Invalid key",
          description: data.message || "The license key was not accepted.",
          variant: "destructive",
        });
      }
    },
    onError: (err: any) => {
      toast({
        title: "Activation failed",
        description: err?.message || "Could not activate license key.",
        variant: "destructive",
      });
    },
  });

  return (
    <div className="min-h-screen bg-background flex items-center justify-center p-4">
      <div className="w-full max-w-md space-y-6">
        {/* Header */}
        <div className="text-center space-y-2">
          <div className="flex justify-center">
            <div className="rounded-full bg-primary/10 p-4">
              <KeyRound className="h-8 w-8 text-primary" />
            </div>
          </div>
          <h1 className="text-2xl font-bold">Activate ExSIEM</h1>
          <p className="text-muted-foreground text-sm">
            Enter your license key to unlock full UI access.
          </p>
        </div>

        {/* Key entry */}
        <Card>
          <CardHeader>
            <CardTitle className="text-base flex items-center gap-2">
              <ShieldCheck className="h-4 w-4" />
              License Key
            </CardTitle>
            <CardDescription>
              Obtain a key from{" "}
              <a
                href="https://github.com/Arkus626/ExSIEM-fixed"
                target="_blank"
                rel="noreferrer"
                className="underline underline-offset-2"
              >
                the ExSIEM registration page
              </a>
              . Air-gapped deployments receive an offline key.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-1.5">
              <Label htmlFor="license-key">License Key</Label>
              <Input
                id="license-key"
                placeholder="EXSIEM-... or EXS1-..."
                value={key}
                onChange={(e) => setKey(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && key.trim()) activateMutation.mutate();
                }}
                className="font-mono"
              />
            </div>
            <Button
              className="w-full"
              onClick={() => activateMutation.mutate()}
              disabled={!key.trim() || activateMutation.isPending}
            >
              {activateMutation.isPending ? "Activating…" : "Activate License"}
            </Button>
          </CardContent>
        </Card>

        {/* Help link */}
        <div className="text-center text-sm text-muted-foreground">
          <a
            href="https://github.com/Arkus626/ExSIEM-fixed/wiki"
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1 underline underline-offset-2"
          >
            <ExternalLink className="h-3.5 w-3.5" />
            Documentation &amp; setup guide
          </a>
        </div>
      </div>
    </div>
  );
}
