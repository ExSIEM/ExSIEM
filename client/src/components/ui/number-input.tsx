import * as React from "react"
import { Input } from "@/components/ui/input"

/**
 * Numeric input that is actually typeable.
 *
 * The pattern it replaces — `value={n} onChange={e => set(parseInt(e.target.value) || X)}`
 * — made controlled number fields unusable: clearing the field parsed "" to NaN,
 * snapped the value back to the fallback on the very next render, and so the user
 * could never blank the field and type a fresh number (only nudge the spinner).
 *
 * This component keeps a local text draft while the field is focused, so any
 * intermediate state ("", "-", half-typed numbers) is allowed. Valid values are
 * propagated live via onValueChange; on blur the draft is committed — empty or
 * unparseable input falls back to `fallback` (else `min`, else 0) and the result
 * is clamped to [min, max]. Blur fires before any Save button's click, so a
 * form can never submit an unclamped mid-edit value.
 */
export interface NumberInputProps
  extends Omit<React.ComponentProps<typeof Input>, "value" | "onChange" | "type" | "min" | "max" | "step"> {
  value: number | null | undefined
  onValueChange: (value: number) => void
  /** Committed when the field is left empty/invalid on blur. Defaults to min, else 0. */
  fallback?: number
  min?: number
  max?: number
  step?: number
  /** Parse as integer (default). Pass false for decimal fields. */
  integer?: boolean
}

const NumberInput = React.forwardRef<HTMLInputElement, NumberInputProps>(
  ({ value, onValueChange, fallback, min, max, step, integer = true, onBlur, onFocus, ...props }, ref) => {
    const [text, setText] = React.useState<string>(value == null ? "" : String(value))
    const [editing, setEditing] = React.useState(false)

    // Mirror external value changes into the display whenever the user isn't
    // mid-edit (e.g. form reset, config loaded from the server).
    React.useEffect(() => {
      if (!editing) setText(value == null ? "" : String(value))
    }, [value, editing])

    const parse = (raw: string): number | null => {
      if (raw.trim() === "") return null
      const n = integer ? parseInt(raw, 10) : parseFloat(raw)
      return Number.isFinite(n) ? n : null
    }

    const clamp = (n: number): number => {
      let out = n
      if (min != null && out < min) out = min
      if (max != null && out > max) out = max
      return out
    }

    return (
      <Input
        {...props}
        ref={ref}
        type="number"
        inputMode={integer ? "numeric" : "decimal"}
        min={min}
        max={max}
        step={step}
        value={text}
        onFocus={(e) => {
          setEditing(true)
          onFocus?.(e)
        }}
        onChange={(e) => {
          const raw = e.target.value
          setText(raw)
          // Propagate valid values immediately (unclamped — clamping while the
          // user is mid-number would fight their keystrokes; blur clamps).
          const n = parse(raw)
          if (n != null) onValueChange(n)
        }}
        onBlur={(e) => {
          setEditing(false)
          const n = parse(text)
          const committed = clamp(n ?? fallback ?? min ?? 0)
          setText(String(committed))
          if (n == null || committed !== n) onValueChange(committed)
          onBlur?.(e)
        }}
      />
    )
  }
)
NumberInput.displayName = "NumberInput"

export { NumberInput }
