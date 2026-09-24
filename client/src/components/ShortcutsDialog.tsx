/**
 * The keys, written down where an analyst can find them.
 *
 * A shortcut nobody is told about is a shortcut nobody uses, and the whole
 * point of these is that the triage loop stops costing mouse trips. Every
 * screen that binds keys shows the same dialog with its own map, so `?` means
 * the same thing everywhere and there is one place to change how it looks.
 *
 * #StumpIndustriesLLC;)
 */
import { Keyboard } from "lucide-react";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";

/** [key, what it does] — rendered in the order given. */
export type Shortcut = readonly [string, string];

export function ShortcutsDialog({
  open,
  onClose,
  shortcuts,
  title = "Keyboard shortcuts",
}: {
  open: boolean;
  onClose: () => void;
  shortcuts: ReadonlyArray<Shortcut>;
  title?: string;
}) {
  return (
    <Dialog open={open} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Keyboard className="h-4 w-4" /> {title}
          </DialogTitle>
        </DialogHeader>
        <div className="space-y-1.5">
          {shortcuts.map(([key, what]) => (
            <div key={key} className="flex items-start gap-3 text-sm">
              <kbd className="min-w-[3.5rem] shrink-0 rounded border bg-muted px-1.5 py-0.5 text-center font-mono text-xs">
                {key}
              </kbd>
              <span className="text-muted-foreground">{what}</span>
            </div>
          ))}
        </div>
      </DialogContent>
    </Dialog>
  );
}
