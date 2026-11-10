import { useEffect, useState } from "react";
import { useQuery, useMutation } from "@tanstack/react-query";
import { useToast } from "@/hooks/use-toast";
import { apiJson, queryClient } from "@/lib/queryClient";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { GitBranch, Loader2, AlertTriangle, CheckCircle, XCircle, PlugZap, Upload, Trash2 } from "lucide-react";
import { formatDateTime } from "@/lib/clock";

// Configuration backup to Git — the card on Backup & Recovery.
//
// Everything shown here is something the server measured: "pushed" is a commit
// id that came back from the repository, "connected" is an answer to a real
// ls-remote, and the object counts are a read of this tenant's configuration.
// The access token is write-only; the server reports only that one is stored.

interface Settings {
  remoteUrl: string; branch: string; pathPrefix: string; authUsername: string | null; hasToken: boolean;
  schedule: string; isEnabled: boolean; nextRunAt: string | null; running: boolean;
  lastRunAt: string | null; lastStatus: string | null; lastError: string | null; lastCommit: string | null; lastFilesChanged: number | null;
}
interface Environment { gitVersion: string | null; privateRemotesAllowed: boolean; sets: { dir: string; label: string }[]; schedules: string[] }
interface Run { id: string; trigger: string; actor: string | null; startedAt: string; status: string; commit: string | null; filesChanged: number | null; redactions: number | null; incomplete: string[]; error: string | null }
interface Preview { files: number; objects: Record<string, number>; redactions: number; incomplete: string[] }
interface Outcome { status: string; commit: string | null; filesChanged: number; redactions: number; incomplete: string[]; error: string | null }

const KEY = ["/api/config-backup/git"];
const RUNS_KEY = ["/api/config-backup/git/runs"];
const SCHEDULE_LABEL: Record<string, string> = { manual: "Only when I press the button", hourly: "Every hour", daily: "Every day", weekly: "Every week" };

function StatusBadge({ status }: { status: string | null }) {
  if (status === "pushed") return <Badge className="bg-green-600 hover:bg-green-600"><CheckCircle className="h-3 w-3 mr-1" />Pushed</Badge>;
  if (status === "unchanged") return <Badge variant="secondary"><CheckCircle className="h-3 w-3 mr-1" />No changes</Badge>;
  if (status === "failed") return <Badge variant="destructive"><XCircle className="h-3 w-3 mr-1" />Failed</Badge>;
  if (status === "running") return <Badge variant="outline"><Loader2 className="h-3 w-3 mr-1 animate-spin" />Running</Badge>;
  return <Badge variant="outline">Never run</Badge>;
}

export function ConfigGitBackupCard() {
  const { toast } = useToast();
  const { data, isLoading, isError } = useQuery<{ settings: Settings | null; environment: Environment }>({ queryKey: KEY });
  const { data: runs } = useQuery<Run[]>({ queryKey: RUNS_KEY, enabled: !!data?.settings });
  const settings = data?.settings ?? null;
  const env = data?.environment;

  const [remoteUrl, setRemoteUrl] = useState("");
  const [branch, setBranch] = useState("main");
  const [pathPrefix, setPathPrefix] = useState("exsiem-config");
  const [authUsername, setAuthUsername] = useState("");
  const [authToken, setAuthToken] = useState("");
  const [schedule, setSchedule] = useState("daily");
  const [isEnabled, setIsEnabled] = useState(true);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [probe, setProbe] = useState<{ ok: boolean; branchExists: boolean; error: string | null } | null>(null);

  // Load the saved values into the form once they arrive (and after a save).
  useEffect(() => {
    if (!settings) return;
    setRemoteUrl(settings.remoteUrl); setBranch(settings.branch); setPathPrefix(settings.pathPrefix);
    setAuthUsername(settings.authUsername ?? ""); setSchedule(settings.schedule); setIsEnabled(settings.isEnabled); setAuthToken("");
  }, [settings?.remoteUrl, settings?.branch, settings?.pathPrefix, settings?.authUsername, settings?.schedule, settings?.isEnabled]);

  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: KEY });
    void queryClient.invalidateQueries({ queryKey: RUNS_KEY });
  };
  // An empty token field means "keep the stored one": it is simply not sent.
  const body = () => ({ remoteUrl: remoteUrl.trim(), branch: branch.trim(), pathPrefix: pathPrefix.trim(), authUsername: authUsername.trim() || null, ...(authToken ? { authToken } : {}), schedule, isEnabled });

  const save = useMutation({
    mutationFn: () => apiJson<{ settings: Settings }>("/api/config-backup/git", "PUT", body()),
    onSuccess: () => { refresh(); toast({ title: "Repository saved", description: "Nothing has been pushed yet — use Back up now, or wait for the schedule." }); },
    onError: (e: any) => toast({ title: "Could not save", description: e?.message || "The settings were not saved", variant: "destructive" }),
  });
  const test = useMutation({
    mutationFn: () => apiJson<{ ok: boolean; branchExists: boolean; error: string | null }>("/api/config-backup/git/test", "POST",
      { remoteUrl: remoteUrl.trim(), branch: branch.trim(), authUsername: authUsername.trim() || null, ...(authToken ? { authToken } : {}) }),
    onSuccess: (r) => setProbe(r),
    onError: (e: any) => setProbe({ ok: false, branchExists: false, error: e?.message || "The test could not be run" }),
  });
  const run = useMutation({
    mutationFn: () => apiJson<Outcome>("/api/config-backup/git/run", "POST"),
    onSuccess: (o) => {
      refresh();
      // Judge the outcome, not the HTTP status: only a commit id or an explicit "no changes" is a success.
      if (o?.status === "pushed") toast({ title: "Configuration pushed", description: `${o.filesChanged} file(s) changed · commit ${o.commit?.slice(0, 10)} · ${o.redactions} secret(s) left out` });
      else if (o?.status === "unchanged") toast({ title: "Nothing to push", description: "The repository already holds the current configuration." });
      else toast({ title: "Backup did not complete", description: o?.error || `Status: ${o?.status ?? "unknown"}`, variant: "destructive" });
    },
    onError: (e: any) => { refresh(); toast({ title: "Backup failed", description: e?.message || "Nothing was pushed", variant: "destructive" }); },
  });
  const loadPreview = useMutation({
    mutationFn: () => apiJson<Preview>("/api/config-backup/git/preview"),
    onSuccess: (p) => setPreview(p),
    onError: (e: any) => toast({ title: "Preview failed", description: e?.message || "Could not read the configuration", variant: "destructive" }),
  });
  const remove = useMutation({
    mutationFn: () => apiJson("/api/config-backup/git", "DELETE"),
    onSuccess: () => { refresh(); setPreview(null); setProbe(null); setRemoteUrl(""); setAuthToken(""); toast({ title: "Repository removed", description: "The settings and stored token were deleted. The repository itself was not touched." }); },
    onError: (e: any) => toast({ title: "Could not remove", description: e?.message || "The settings were not removed", variant: "destructive" }),
  });

  const labelOf = (dir: string) => env?.sets.find((s) => s.dir === dir)?.label ?? dir;
  const gitMissing = !!env && !env.gitVersion;
  const dirty = !settings || settings.remoteUrl !== remoteUrl.trim() || settings.branch !== branch.trim() || settings.pathPrefix !== pathPrefix.trim()
    || (settings.authUsername ?? "") !== authUsername.trim() || settings.schedule !== schedule || settings.isEnabled !== isEnabled || authToken !== "";

  return (
    <Card className="mt-8" data-testid="config-git-backup-card">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-foreground">
          <GitBranch className="h-5 w-5 text-primary" />
          Configuration backup to Git
          {settings && <span className="ml-2"><StatusBadge status={settings.running ? "running" : settings.lastStatus} /></span>}
        </CardTitle>
        <CardDescription>
          Commits this tenant's rules, playbooks, parsers, saved searches, reference sets, integrations and settings to a Git
          repository you choose — one file per object, so the repository's history is the change history of your content.
          It does not replace the database backup above (events, cases and users are not in it), and <strong>secrets are
          never written</strong>: passwords, API keys, tokens and credential-bearing webhook URLs are replaced by a marker.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-6">
        {isLoading && <div className="text-sm text-muted-foreground flex items-center gap-2"><Loader2 className="h-4 w-4 animate-spin" />Loading…</div>}
        {isError && <div className="text-sm text-red-500 flex items-center gap-2" data-testid="config-git-load-error"><AlertTriangle className="h-4 w-4" />Could not load the configuration backup settings.</div>}
        {gitMissing && (
          <div className="rounded-md border border-red-300 dark:border-red-900 bg-red-50 dark:bg-red-950/40 p-3 text-sm" data-testid="config-git-missing">
            <strong>git is not installed on this server.</strong> Install it (<code>apt-get install git</code>, or rebuild the container image) — settings can be saved, but no backup can run until then.
          </div>
        )}

        {env && (
          <>
            <div className="grid gap-4 md:grid-cols-2">
              <div className="md:col-span-2 space-y-1">
                <Label htmlFor="cfg-git-url">Repository URL (https)</Label>
                <Input id="cfg-git-url" data-testid="config-git-url" placeholder="https://git.example.com/soc/exsiem-config.git" value={remoteUrl} onChange={(e) => { setRemoteUrl(e.target.value); setProbe(null); }} />
                <p className="text-xs text-muted-foreground">
                  Any Git server reachable over HTTPS. Use a <strong>private</strong> repository.
                  {env.privateRemotesAllowed ? " Servers on private addresses are allowed on this deployment." : " A server on a private address needs EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS=true."}
                </p>
              </div>
              <div className="space-y-1">
                <Label htmlFor="cfg-git-branch">Branch</Label>
                <Input id="cfg-git-branch" data-testid="config-git-branch" value={branch} onChange={(e) => setBranch(e.target.value)} />
                <p className="text-xs text-muted-foreground">Created on the first backup if it does not exist. Never force-pushed.</p>
              </div>
              <div className="space-y-1">
                <Label htmlFor="cfg-git-prefix">Folder in the repository</Label>
                <Input id="cfg-git-prefix" data-testid="config-git-prefix" value={pathPrefix} onChange={(e) => setPathPrefix(e.target.value)} />
                <p className="text-xs text-muted-foreground">Everything in this folder is replaced on each backup; the rest of the repository is left alone. Give each tenant its own folder.</p>
              </div>
              <div className="space-y-1">
                <Label htmlFor="cfg-git-user">Username</Label>
                <Input id="cfg-git-user" data-testid="config-git-username" placeholder="exsiem" autoComplete="off" value={authUsername} onChange={(e) => setAuthUsername(e.target.value)} />
                <p className="text-xs text-muted-foreground">Most servers accept any name with an access token.</p>
              </div>
              <div className="space-y-1">
                <Label htmlFor="cfg-git-token">Access token</Label>
                <Input id="cfg-git-token" data-testid="config-git-token" type="password" autoComplete="new-password"
                  placeholder={settings?.hasToken ? "A token is stored — leave empty to keep it" : "A token with write access to this one repository"}
                  value={authToken} onChange={(e) => { setAuthToken(e.target.value); setProbe(null); }} />
                <p className="text-xs text-muted-foreground">Stored encrypted and never shown again. Scope it to this repository only.</p>
              </div>
              <div className="space-y-1">
                <Label>Schedule</Label>
                <Select value={schedule} onValueChange={setSchedule}>
                  <SelectTrigger data-testid="config-git-schedule"><SelectValue /></SelectTrigger>
                  <SelectContent>{env.schedules.map((s) => <SelectItem key={s} value={s}>{SCHEDULE_LABEL[s] ?? s}</SelectItem>)}</SelectContent>
                </Select>
                <p className="text-xs text-muted-foreground">A run with nothing changed makes no commit.</p>
              </div>
              <div className="flex items-center gap-3 pt-6">
                <Switch id="cfg-git-enabled" checked={isEnabled} onCheckedChange={setIsEnabled} data-testid="config-git-enabled" />
                <Label htmlFor="cfg-git-enabled">Scheduled backups enabled</Label>
              </div>
            </div>

            {probe && (
              <div className={`rounded-md border p-3 text-sm ${probe.ok ? "border-green-300 dark:border-green-900" : "border-red-300 dark:border-red-900"}`} data-testid="config-git-probe">
                {probe.ok
                  ? <>The repository answered with these credentials. {probe.branchExists ? "The branch exists." : "The branch does not exist yet — the first backup creates it."} This checks reading; write access is proven by the first backup.</>
                  : <>The repository did not answer: {probe.error}</>}
              </div>
            )}

            <div className="flex flex-wrap gap-2">
              <Button onClick={() => save.mutate()} disabled={save.isPending || !remoteUrl.trim() || !dirty} data-testid="config-git-save">
                {save.isPending && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}Save
              </Button>
              <Button variant="outline" onClick={() => test.mutate()} disabled={test.isPending || !remoteUrl.trim() || gitMissing} data-testid="config-git-test">
                {test.isPending ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <PlugZap className="h-4 w-4 mr-2" />}Test connection
              </Button>
              <Button variant="outline" onClick={() => loadPreview.mutate()} disabled={loadPreview.isPending} data-testid="config-git-preview">
                {loadPreview.isPending && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}What would be backed up?
              </Button>
              <Button variant="default" onClick={() => run.mutate()} disabled={run.isPending || !settings || dirty || gitMissing || settings.running}
                title={!settings ? "Save a repository first" : dirty ? "Save your changes first" : undefined} data-testid="config-git-run">
                {run.isPending ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Upload className="h-4 w-4 mr-2" />}Back up now
              </Button>
              {settings && (
                <Button variant="ghost" className="text-red-600" onClick={() => remove.mutate()} disabled={remove.isPending} data-testid="config-git-remove">
                  <Trash2 className="h-4 w-4 mr-2" />Remove repository
                </Button>
              )}
            </div>

            {settings && (
              <div className="text-sm text-muted-foreground space-y-1" data-testid="config-git-status">
                <div>Last run: {settings.lastRunAt ? formatDateTime(settings.lastRunAt) : "never"}{settings.lastCommit && <> · last commit <code>{settings.lastCommit.slice(0, 10)}</code></>}</div>
                <div>Next scheduled run: {settings.nextRunAt ? formatDateTime(settings.nextRunAt) : "none (manual, or disabled)"}</div>
                {settings.lastStatus === "failed" && settings.lastError && <div className="text-red-500" data-testid="config-git-last-error">Last failure: {settings.lastError}</div>}
              </div>
            )}

            {preview && (
              <div className="rounded-md border border-border p-3 text-sm space-y-2" data-testid="config-git-preview-result">
                <div><strong>{preview.files}</strong> files would be written; <strong>{preview.redactions}</strong> secret value(s) would be left out.</div>
                {preview.incomplete.length > 0 && <div className="text-red-500">Incomplete (row cap reached): {preview.incomplete.map(labelOf).join(", ")}</div>}
                <div className="grid gap-x-6 gap-y-1 md:grid-cols-3">
                  {Object.entries(preview.objects).filter(([, n]) => n > 0).map(([dir, n]) => <div key={dir}>{labelOf(dir)}: {n}</div>)}
                </div>
              </div>
            )}

            {runs && runs.length > 0 && (
              <Table data-testid="config-git-runs">
                <TableHeader><TableRow><TableHead>When</TableHead><TableHead>Started by</TableHead><TableHead>Result</TableHead><TableHead>Commit</TableHead><TableHead>Files changed</TableHead><TableHead>Detail</TableHead></TableRow></TableHeader>
                <TableBody>
                  {runs.slice(0, 10).map((r) => (
                    <TableRow key={r.id}>
                      <TableCell>{formatDateTime(r.startedAt)}</TableCell>
                      <TableCell>{r.trigger === "schedule" ? "Schedule" : r.actor ?? "Administrator"}</TableCell>
                      <TableCell><StatusBadge status={r.status} /></TableCell>
                      <TableCell>{r.commit ? <code>{r.commit.slice(0, 10)}</code> : "—"}</TableCell>
                      <TableCell>{r.filesChanged ?? "—"}</TableCell>
                      <TableCell className="max-w-md text-xs">{r.error ?? (r.incomplete.length ? `Incomplete: ${r.incomplete.map(labelOf).join(", ")}` : "")}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </>
        )}
      </CardContent>
    </Card>
  );
}
