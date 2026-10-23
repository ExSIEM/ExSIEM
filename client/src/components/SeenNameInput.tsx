/**
 * A text input that drops down the host or user names this tenant has seen as
 * you type (the Log Search quick filters). Focus an empty box to see the most
 * recently seen; type to narrow. ↑/↓ move, Enter or Tab picks the highlighted
 * name, Enter with nothing highlighted runs the search, Esc closes.
 */
import { useState } from "react";
import { Input } from "@/components/ui/input";
import { useSeenNames } from "@/hooks/useSeenNames";
import { seenAgo, type ValueKind } from "@/lib/searchSuggestions";

interface SeenNameInputProps {
  kind: ValueKind;
  id: string;
  value: string;
  onChange: (value: string) => void;
  /** Enter with no name highlighted. */
  onSubmit: () => void;
  placeholder?: string;
  testId: string;
}

export function SeenNameInput({ kind, id, value, onChange, onSubmit, placeholder, testId }: SeenNameInputProps) {
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(-1);
  const names = useSeenNames(kind, value.trim(), open);
  const shown = open && names.length > 0;
  const pick = (v: string) => { onChange(v); setOpen(false); setActive(-1); };
  return (
    <div className="relative">
      <Input
        id={id}
        placeholder={placeholder}
        value={value}
        autoComplete="off"
        role="combobox"
        aria-expanded={shown}
        aria-controls={`${id}-names`}
        aria-autocomplete="list"
        onChange={(e) => { onChange(e.target.value); setOpen(true); setActive(-1); }}
        onFocus={() => setOpen(true)}
        onBlur={() => { setOpen(false); setActive(-1); }}
        onKeyDown={(e) => {
          if (shown && e.key === "ArrowDown") { e.preventDefault(); setActive((i) => (i + 1) % names.length); return; }
          if (shown && e.key === "ArrowUp") { e.preventDefault(); setActive((i) => (i <= 0 ? names.length - 1 : i - 1)); return; }
          if (shown && e.key === "Escape") { e.preventDefault(); setOpen(false); setActive(-1); return; }
          if (shown && active >= 0 && (e.key === "Enter" || e.key === "Tab")) { e.preventDefault(); pick(names[active].value); return; }
          if (e.key === "Enter") { setOpen(false); onSubmit(); }
        }}
        data-testid={testId}
      />
      {shown && (
        <ul
          id={`${id}-names`}
          role="listbox"
          data-testid={`${testId}-names`}
          className="absolute z-50 mt-1 max-h-64 w-full overflow-auto rounded-md border bg-popover p-1 text-popover-foreground shadow-md"
        >
          {names.map((n, i) => {
            const where = n.origins.filter((o) => o !== "logs").join(", ");
            const ago = seenAgo(n.lastSeen);
            return (
              <li
                key={n.value}
                role="option"
                aria-selected={i === active}
                data-testid={`${testId}-name`}
                className={`flex cursor-pointer items-center justify-between gap-3 rounded-sm px-2 py-1 text-sm ${i === active ? "bg-accent text-accent-foreground" : "hover:bg-accent/60"}`}
                onMouseDown={(e) => { e.preventDefault(); pick(n.value); }}
              >
                <span className="truncate font-mono">{n.value}</span>
                <span className="shrink-0 text-xs text-muted-foreground">
                  {[ago ? `seen ${ago}` : "", where].filter(Boolean).join(" · ")}
                </span>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
