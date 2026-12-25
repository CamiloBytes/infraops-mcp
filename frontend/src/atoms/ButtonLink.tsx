import { Link, type LinkProps } from "react-router-dom";
import { button, cx } from "../ui";
import type { ButtonVariant } from "./Button";

const styles: Record<ButtonVariant, string> = {
  primary: button.primary,
  dark: button.dark,
  outline: button.outline,
  danger: button.danger,
  text: button.text,
  mini: button.mini,
};

export function ButtonLink({ variant = "primary", className, ...rest }: LinkProps & { variant?: ButtonVariant }) {
  return <Link {...rest} className={cx(styles[variant], className)} />;
}
