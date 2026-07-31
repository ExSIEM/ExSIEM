import * as React from "react";
import { Input } from "@/components/ui/input";

export interface ComboboxOption {
  value: string;
  label?: string;
  description?: string;
}

interface ComboboxInputProps
  extends Omit<React.ComponentProps<"input">, "value" | "onChange" | "list"> {
  value: string;
  onValueChange: (value: string) => void;
  options: ComboboxOption[];
}

// A "pick-or-type" control: renders a normal text input backed by a native
// <datalist> so the user gets a populated dropdown of suggestions AND can still
// type a custom value. Used by the rule builders for the Field and Value inputs,
// which previously were blank free-text boxes with nothing to choose from.
//
// A native datalist is used deliberately: it needs no popover/open state per row,
// works with keyboard + screen readers out of the box, and never traps focus —
// important because these controls are rendered many times inside a scrolling
// condition list.
let _uid = 0;
const ComboboxInput = React.forwardRef<HTMLInputElement, ComboboxInputProps>(
  ({ value, onValueChange, options, ...props }, ref) => {
    // Stable, unique id per instance so multiple condition rows don't collide on
    // the same datalist. useState initialiser runs once per mount.
    const [listId] = React.useState(() => `combobox-list-${++_uid}`);
    return (
      <>
        <Input
          {...props}
          ref={ref}
          list={listId}
          value={value}
          onChange={(e) => onValueChange(e.target.value)}
        />
        <datalist id={listId}>
          {options.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.description ? `${opt.label ?? opt.value} — ${opt.description}` : (opt.label ?? opt.value)}
            </option>
          ))}
        </datalist>
      </>
    );
  }
);
ComboboxInput.displayName = "ComboboxInput";

export { ComboboxInput };
