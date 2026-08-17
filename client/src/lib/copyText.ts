// Clipboard helper that works on insecure origins. navigator.clipboard is
// undefined outside secure contexts (plain-HTTP on-prem deployments), where an
// unguarded writeText() throws synchronously in the click handler and the
// button just dies. Falls back to the legacy textarea/execCommand path.
export async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch { /* fall through to legacy path */ }
  // Cleanup in finally (B42 bundle-022 candidate, verified): execCommand can
  // throw, and removing the textarea only on the success path leaked the
  // hidden element into document.body on every failed copy.
  let ta: HTMLTextAreaElement | null = null;
  try {
    ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    return document.execCommand("copy");
  } catch {
    return false;
  } finally {
    if (ta && ta.parentNode) { try { ta.parentNode.removeChild(ta); } catch { /* already gone */ } }
  }
}
