import { useState, useEffect, useMemo } from "react";
import QRCode from "qrcode";
import { ShieldAlert, Smartphone, Share2, CheckCircle, Chrome, Apple, AlertTriangle, Copy, Wifi, type LucideIcon } from "lucide-react";
import { Link } from "wouter";
import { assessMobileUrl, mobileDestination } from "@/lib/deploymentOrigin";
import { apiJson } from "@/lib/queryClient";
import { copyText } from "@/lib/copyText";

function Step({ num, title, children }: { num: number; title: string; children: React.ReactNode }) {
  return (
    <div style={{ display: "flex", gap: 14, marginBottom: 20 }}>
      <div style={{
        flexShrink: 0,
        width: 28, height: 28,
        borderRadius: "50%",
        background: "#dc2626",
        color: "#fff",
        fontSize: 13,
        fontWeight: 700,
        display: "flex", alignItems: "center", justifyContent: "center",
      }}>
        {num}
      </div>
      <div>
        <div style={{ fontWeight: 600, color: "#f1f5f9", marginBottom: 4, fontSize: 14 }}>{title}</div>
        <div style={{ color: "#94a3b8", fontSize: 13, lineHeight: 1.5 }}>{children}</div>
      </div>
    </div>
  );
}

function PlatformCard({ icon: Icon, title, color, children }: {
  icon: LucideIcon;
  title: string;
  color: string;
  children: React.ReactNode;
}) {
  return (
    <div style={{
      background: "#1e293b",
      border: `1px solid ${color}33`,
      borderRadius: 12,
      padding: "16px 18px",
      flex: "1 1 280px",
    }}>
      <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 14 }}>
        <Icon size={20} color={color} />
        <span style={{ fontWeight: 700, color: "#f1f5f9", fontSize: 15 }}>{title}</span>
      </div>
      {children}
    </div>
  );
}

interface InstallConfig {
  publicBaseUrl: string | null;
  configured: boolean;
  invalidReason: string | null;
  forwardedOrigin: string | null;
  /**
   * An address this HOST answers to, worked out server-side — a
   * forward-confirmed DNS name or a routable LAN address. Null when the host
   * has nothing routable. It is what lets the first-run case produce a working
   * QR code instead of only an accurate refusal.
   */
  resolvedOrigin: string | null;
  addressCandidates: Array<{ url: string; kind: string; detail: string }>;
  envVar: string;
}

export default function MobileInstall() {
  const [qrDataUrl, setQrDataUrl] = useState<string>("");
  const [isStandalone] = useState(
    window.matchMedia("(display-mode: standalone)").matches ||
    (navigator as any).standalone === true
  );

  // Where the deployment says it lives. The browser origin is a guess about
  // OTHER devices, and on a first-run self-hosted install it is usually the
  // wrong one (B54-UX-006).
  const [config, setConfig] = useState<InstallConfig | null>(null);
  const [override, setOverride] = useState<string>("");
  const [probe, setProbe] = useState<{ state: "idle" | "testing" | "reached" | "unreachable"; detail?: string }>({ state: "idle" });
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let cancelled = false;
    // Through the shared transport, so the selected workspace travels with it
    // like every other /api call — a raw fetch() here would be tenant-blind.
    apiJson<InstallConfig>("/api/mobile/install-config")
      .then((c) => { if (!cancelled && c) setConfig(c); })
      .catch(() => { /* the page still works off the browser origin + its guards */ });
    return () => { cancelled = true; };
  }, []);

  // Preference order: what the operator typed here, then the deployment's
  // configured public URL, then — only when the browser origin cannot be used
  // by another device — what a reverse proxy says this request arrived as, then
  // the address the server worked out for itself, then the browser origin.
  //
  // That fourth step is the one that makes the first-run case work rather than
  // merely fail honestly: an administrator on the ExSIEM box has a loopback
  // origin, no PUBLIC_BASE_URL and no proxy, and used to be shown an accurate
  // refusal and an empty text box. The host knows its own LAN address; offering
  // it turns a dead end into one confirmation.
  const candidate = useMemo(() => {
    if (override.trim()) return override.trim();
    if (config?.publicBaseUrl) return config.publicBaseUrl;
    if (!assessMobileUrl(window.location.origin).usableForQr) {
      if (config?.forwardedOrigin && assessMobileUrl(config.forwardedOrigin).usableForQr) return config.forwardedOrigin;
      if (config?.resolvedOrigin && assessMobileUrl(config.resolvedOrigin).usableForQr) return config.resolvedOrigin;
    }
    return window.location.origin;
  }, [override, config]);

  const assessment = useMemo(() => assessMobileUrl(candidate), [candidate]);
  const mobileUrl = assessment.origin ? mobileDestination(assessment.origin) : "";

  useEffect(() => {
    // Never encode an address another device cannot use. A QR code pointing at
    // loopback is not a degraded install path — it is a broken one that looks
    // exactly like a working one, which is how Build 54 shipped it.
    if (!assessment.usableForQr || !mobileUrl) { setQrDataUrl(""); return; }
    QRCode.toDataURL(mobileUrl, {
      width: 200,
      margin: 2,
      color: { dark: "#f1f5f9", light: "#0f172a" },
    }).then(setQrDataUrl).catch(() => setQrDataUrl(""));
  }, [mobileUrl, assessment.usableForQr]);

  // Reset any previous verdict when the address changes.
  useEffect(() => { setProbe({ state: "idle" }); }, [candidate]);

  /**
   * Does anything answer at that address? Run from THIS computer, so it proves
   * the host is up and routable from here — a phone additionally has to be on
   * the same network, which the result says out loud rather than implying.
   * `no-cors` because the response of a different origin is not readable; a
   * resolved fetch means the request reached something.
   */
  const testReachability = async () => {
    if (!assessment.origin) return;
    setProbe({ state: "testing" });
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 5000);
    try {
      // Deliberately NOT the shared transport: this targets a DIFFERENT origin
      // (the address the operator wants their phone to use), so it must carry
      // no session cookie and no tenant header — it is a reachability probe,
      // not an API call. `no-cors` because a cross-origin response is not
      // readable; a resolved fetch means the request reached something.
      await fetch(`${assessment.origin}/api/health`, { mode: "no-cors", credentials: "omit", signal: ctrl.signal, cache: "no-store" });
      setProbe({ state: "reached", detail: `Something answered at ${assessment.origin} from this computer.` });
    } catch {
      setProbe({ state: "unreachable", detail: `Nothing answered at ${assessment.origin} within 5s from this computer.` });
    } finally {
      clearTimeout(timer);
    }
  };

  const copyLink = async () => {
    if (!mobileUrl) return;
    setCopied(await copyText(mobileUrl));
    setTimeout(() => setCopied(false), 2000);
  };

  // The address input + reachability test, shown in both the blocked and the
  // working state: the operator is the only one who knows what their phone can
  // reach, and the page should let them say so instead of guessing again.
  const addressControls = (
    <div style={{ width: "100%", display: "flex", flexDirection: "column", gap: 8 }}>
      <label style={{ color: "#94a3b8", fontSize: 12 }} htmlFor="mobile-base-url">
        Address this ExSIEM instance is reachable at from your phone
      </label>
      <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
        <input
          id="mobile-base-url"
          data-testid="mobile-base-url"
          value={override}
          onChange={(e) => setOverride(e.target.value)}
          placeholder={config?.publicBaseUrl || "https://siem.example.com or http://192.168.1.10:5000"}
          style={{
            flex: "1 1 260px",
            background: "#0f172a",
            border: "1px solid #334155",
            borderRadius: 8,
            padding: "8px 12px",
            color: "#f1f5f9",
            fontSize: 13,
          }}
        />
        <button
          type="button"
          onClick={testReachability}
          disabled={!assessment.origin || probe.state === "testing"}
          data-testid="test-mobile-url"
          style={{
            background: "#334155",
            color: "#f1f5f9",
            border: "none",
            borderRadius: 8,
            padding: "8px 14px",
            fontSize: 13,
            fontWeight: 600,
            cursor: assessment.origin ? "pointer" : "not-allowed",
            display: "flex", alignItems: "center", gap: 6,
          }}
        >
          <Wifi size={14} />
          {probe.state === "testing" ? "Testing…" : "Test address"}
        </button>
      </div>
      {probe.state !== "idle" && probe.state !== "testing" && (
        <p style={{ margin: 0, fontSize: 12, color: probe.state === "reached" ? "#4ade80" : "#fca5a5" }}>
          {probe.detail}{" "}
          {probe.state === "reached"
            ? "Your phone must also be able to reach it — on a private address that means the same Wi-Fi network."
            : "Check the host, port, and any firewall between this machine and ExSIEM."}
        </p>
      )}
      <p style={{ margin: 0, fontSize: 12, color: "#64748b" }}>
        {config?.configured
          ? `Default comes from ${config.envVar} on the server (${config.publicBaseUrl}).`
          : `Set ${config?.envVar ?? "PUBLIC_BASE_URL"} on the server to make this the permanent default for QR codes and outbound links.`}
        {config?.invalidReason ? ` Server reports: ${config.invalidReason}.` : ""}
      </p>
    </div>
  );

  if (isStandalone) {
    return (
      <div style={{
        background: "#0f172a",
        minHeight: "100dvh",
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        justifyContent: "center",
        padding: 24,
        fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif',
      }}>
        <CheckCircle size={64} color="#22c55e" style={{ marginBottom: 20 }} />
        <h1 style={{ fontSize: 22, fontWeight: 700, color: "#f1f5f9", marginBottom: 8, textAlign: "center" }}>
          You're using the app!
        </h1>
        <p style={{ color: "#94a3b8", textAlign: "center", marginBottom: 24 }}>
          ExSIEM is already running as an installed app on your device.
        </p>
        <Link href="/mobile">
          <a style={{
            background: "#dc2626",
            color: "#fff",
            borderRadius: 10,
            padding: "12px 28px",
            fontWeight: 600,
            textDecoration: "none",
            fontSize: 15,
          }}>
            Open Mobile Dashboard
          </a>
        </Link>
      </div>
    );
  }

  return (
    <div style={{
      background: "#0f172a",
      minHeight: "100dvh",
      color: "#f1f5f9",
      fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif',
      maxWidth: 720,
      margin: "0 auto",
      padding: "32px 20px 60px",
    }}>
      {/* Header */}
      <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 32 }}>
        <ShieldAlert size={32} color="#dc2626" />
        <div>
          <h1 style={{ fontSize: 22, fontWeight: 700, margin: 0 }}>ExSIEM Mobile App</h1>
          <p style={{ color: "#64748b", margin: 0, fontSize: 13 }}>
            Install on iOS or Android — no App Store required
          </p>
        </div>
      </div>

      {/* QR Code — only for an address another device can actually reach */}
      <div style={{
        background: "#1e293b",
        borderRadius: 16,
        padding: 24,
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        gap: 12,
        marginBottom: 32,
        border: assessment.usableForQr ? "1px solid #334155" : "1px solid rgba(245,158,11,0.4)",
      }}>
        {assessment.usableForQr ? (
          <>
            <Smartphone size={24} color="#94a3b8" />
            <p style={{ color: "#94a3b8", fontSize: 13, margin: 0, textAlign: "center" }}>
              Scan with your phone camera to open the mobile dashboard
            </p>
            {qrDataUrl ? (
              <img src={qrDataUrl} alt="QR code for ExSIEM mobile" style={{ borderRadius: 8 }} data-testid="mobile-qr" />
            ) : (
              <div style={{
                width: 200, height: 200,
                background: "#0f172a",
                borderRadius: 8,
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                color: "#64748b",
                fontSize: 12,
              }}>
                Generating QR…
              </div>
            )}
            <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap", justifyContent: "center" }}>
              <code style={{
                background: "#0f172a",
                border: "1px solid #334155",
                borderRadius: 6,
                padding: "6px 12px",
                fontSize: 12,
                color: "#94a3b8",
                wordBreak: "break-all",
                textAlign: "center",
              }}>
                {mobileUrl}
              </code>
              <button
                type="button"
                onClick={copyLink}
                data-testid="copy-mobile-url"
                style={{
                  background: "#334155", color: "#f1f5f9", border: "none", borderRadius: 6,
                  padding: "6px 10px", fontSize: 12, cursor: "pointer", display: "flex", alignItems: "center", gap: 6,
                }}
              >
                <Copy size={12} />
                {copied ? "Copied" : "Copy link"}
              </button>
            </div>
          </>
        ) : (
          <div style={{ width: "100%" }} data-testid="mobile-origin-blocked">
            <div style={{ display: "flex", gap: 10, alignItems: "flex-start", marginBottom: 12 }}>
              <AlertTriangle size={20} color="#f59e0b" style={{ flexShrink: 0, marginTop: 2 }} />
              <div>
                <h2 style={{ margin: "0 0 6px", fontSize: 15, fontWeight: 700, color: "#fbbf24" }}>
                  This address cannot be used to install on a phone
                </h2>
                {assessment.problems.map((p) => (
                  <p key={p} style={{ margin: "0 0 6px", color: "#cbd5e1", fontSize: 13, lineHeight: 1.5 }}>{p}</p>
                ))}
                {assessment.guidance.map((g) => (
                  <p key={g} style={{ margin: "0 0 6px", color: "#94a3b8", fontSize: 13, lineHeight: 1.5 }}>{g}</p>
                ))}
              </div>
            </div>
            {addressControls}
          </div>
        )}
      </div>

      {/* Reachable, but not a secure context: installable behaviour and push
          are withheld by phone browsers over plain HTTP, so say so here rather
          than letting the operator discover it at "Enable Offense Alerts". */}
      {assessment.usableForQr && !assessment.pwaCapable && (
        <div style={{
          background: "rgba(245,158,11,0.08)",
          border: "1px solid rgba(245,158,11,0.3)",
          borderRadius: 12,
          padding: "14px 18px",
          marginBottom: 32,
          display: "flex", gap: 10, alignItems: "flex-start",
        }} data-testid="mobile-insecure-context">
          <AlertTriangle size={18} color="#f59e0b" style={{ flexShrink: 0, marginTop: 2 }} />
          <div>
            <h3 style={{ margin: "0 0 6px", fontSize: 14, fontWeight: 600, color: "#fbbf24" }}>
              Opens on a phone, but cannot be installed or send alerts
            </h3>
            {assessment.problems.concat(assessment.guidance).map((t) => (
              <p key={t} style={{ margin: "0 0 6px", color: "#cbd5e1", fontSize: 13, lineHeight: 1.5 }}>{t}</p>
            ))}
          </div>
        </div>
      )}

      {/* Let the operator correct the address even when the current one works —
          the browser origin is frequently not the one the phone should use. */}
      {assessment.usableForQr && (
        <div style={{
          background: "#1e293b",
          border: "1px solid #334155",
          borderRadius: 12,
          padding: "14px 18px",
          marginBottom: 32,
        }}>
          {addressControls}
        </div>
      )}

      {/* Platform guides */}
      <h2 style={{ fontSize: 15, fontWeight: 600, color: "#94a3b8", marginBottom: 16, textTransform: "uppercase", letterSpacing: "0.05em" }}>
        Install Instructions
      </h2>
      <div style={{ display: "flex", gap: 16, flexWrap: "wrap", marginBottom: 32 }}>
        <PlatformCard icon={Apple} title="iPhone / iPad (Safari)" color="#f1f5f9">
          <Step num={1} title="Open in Safari">
            Paste the link above or scan the QR code with your camera app. Must use <strong>Safari</strong> — other browsers don't support PWA install on iOS.
          </Step>
          <Step num={2} title='Tap the Share button'>
            The share icon (<Share2 size={12} style={{ display: "inline", verticalAlign: "middle" }} />) is at the bottom of the screen.
          </Step>
          <Step num={3} title='"Add to Home Screen"'>
            Scroll down in the share sheet and tap <strong>Add to Home Screen</strong>. Tap <strong>Add</strong> to confirm.
          </Step>
          <Step num={4} title="Open it from the Home Screen">
            iOS keeps the installed app's sign-in separate from Safari's, so sign in once there and it stays signed in.
            Offense alerts need iOS 16.4 or later and work only inside the installed app — <strong>Safari itself cannot receive push</strong>, so tap <strong>Enable Offense Alerts</strong> from the app icon, not from a Safari tab.
          </Step>
        </PlatformCard>

        <PlatformCard icon={Chrome} title="Android (Chrome)" color="#4ade80">
          <Step num={1} title="Open in Chrome">
            Paste the link above or scan the QR code.
          </Step>
          <Step num={2} title='Tap the menu (⋮)'>
            Three-dot menu in the top right corner of Chrome.
          </Step>
          <Step num={3} title='"Add to Home screen"'>
            Tap <strong>Add to Home screen</strong> (or <strong>Install app</strong> if Chrome shows an install banner). Tap <strong>Add</strong>.
          </Step>
        </PlatformCard>
      </div>

      {/* After install */}
      <div style={{
        background: "rgba(220,38,38,0.1)",
        border: "1px solid rgba(220,38,38,0.2)",
        borderRadius: 12,
        padding: "14px 18px",
        marginBottom: 32,
      }}>
        <h3 style={{ margin: "0 0 8px", fontSize: 14, fontWeight: 600, color: "#fca5a5" }}>
          After installing
        </h3>
        <ul style={{ margin: 0, padding: "0 0 0 16px", color: "#94a3b8", fontSize: 13, lineHeight: 1.8 }}>
          <li>Open the ExSIEM icon from your home screen — it launches full-screen with no browser chrome</li>
          {assessment.pwaCapable ? (
            <li>Tap <strong style={{ color: "#f1f5f9" }}>Enable Offense Alerts</strong> in the mobile dashboard to receive push notifications for critical and high-severity offenses</li>
          ) : (
            <li>
              <strong style={{ color: "#f1f5f9" }}>Offense push alerts are not available from this address.</strong>{" "}
              Phone browsers only grant service workers and push over HTTPS, so serve ExSIEM through a reverse proxy with a
              certificate and set <code>PUBLIC_BASE_URL</code> to that address before enabling alerts.
            </li>
          )}
          <li>On Android the installed app shares Chrome's sign-in. On iOS it has its own: sign in once inside the app and it stays signed in.</li>
        </ul>
      </div>

      <Link href="/mobile">
        <a style={{
          display: "inline-block",
          background: "#dc2626",
          color: "#fff",
          borderRadius: 10,
          padding: "12px 28px",
          fontWeight: 600,
          textDecoration: "none",
          fontSize: 15,
          marginBottom: 16,
        }}>
          Open Mobile Dashboard
        </a>
      </Link>
      <br />
      <Link href="/">
        <a style={{ color: "#64748b", fontSize: 13, textDecoration: "none" }}>← Back to Home</a>
      </Link>
    </div>
  );
}
