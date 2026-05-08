import { useState, useEffect } from "react";
import QRCode from "qrcode";
import { ShieldAlert, Smartphone, Share2, CheckCircle, Chrome, Apple } from "lucide-react";
import { Link } from "wouter";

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
  icon: React.ComponentType<{ size?: number; color?: string }>;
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

export default function MobileInstall() {
  const [qrDataUrl, setQrDataUrl] = useState<string>("");
  const [isStandalone] = useState(
    window.matchMedia("(display-mode: standalone)").matches ||
    (navigator as any).standalone === true
  );

  const mobileUrl = `${window.location.origin}/mobile`;

  useEffect(() => {
    QRCode.toDataURL(mobileUrl, {
      width: 200,
      margin: 2,
      color: { dark: "#f1f5f9", light: "#0f172a" },
    }).then(setQrDataUrl).catch(() => {});
  }, [mobileUrl]);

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
      minHeight: "100vh",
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

      {/* QR Code */}
      <div style={{
        background: "#1e293b",
        borderRadius: 16,
        padding: 24,
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        gap: 12,
        marginBottom: 32,
        border: "1px solid #334155",
      }}>
        <Smartphone size={24} color="#94a3b8" />
        <p style={{ color: "#94a3b8", fontSize: 13, margin: 0, textAlign: "center" }}>
          Scan with your phone camera to open the mobile dashboard
        </p>
        {qrDataUrl ? (
          <img src={qrDataUrl} alt="QR code for ExSIEM mobile" style={{ borderRadius: 8 }} />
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
      </div>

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
          <li>Tap <strong style={{ color: "#f1f5f9" }}>Enable Offense Alerts</strong> in the mobile dashboard to receive push notifications for critical and high-severity offenses</li>
          <li>You stay signed in automatically via your existing ExSIEM session</li>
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
