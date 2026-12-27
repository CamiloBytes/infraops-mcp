import type { InputHTMLAttributes } from "react";
import { Field, Input } from "../atoms";

export function TextField({ label, hint, ...input }: InputHTMLAttributes<HTMLInputElement> & { label: string; hint?: string }) {
  return (
    <Field label={label} hint={hint}>
      <Input {...input} />
    </Field>
  );
}
