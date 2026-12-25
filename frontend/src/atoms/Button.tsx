import type { ButtonHTMLAttributes } from "react";
import { button, cx } from "../ui";

export type ButtonVariant = "primary" | "dark" | "outline" | "danger" | "text" | "mini";

const styles: Record<ButtonVariant, string> = {
  primary: button.primary,
  dark: button.dark,
  outline: button.outline,
  danger: button.danger,
  text: button.text,
  mini: button.mini,
};

export function Button({ variant = "primary", type = "button", className, ...rest }: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: ButtonVariant }) {
  return <button type={type} {...rest} className={cx(styles[variant], className)} />;
}
