import type { InputHTMLAttributes } from "react";

export function TextField({ label, hint, ...input }: InputHTMLAttributes<HTMLInputElement> & { label: string; hint?: string }) {
  return <label>{label}<input {...input} />{hint && <small>{hint}</small>}</label>;
}
