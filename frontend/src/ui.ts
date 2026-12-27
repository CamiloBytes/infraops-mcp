export function cx(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(" ");
}

const focus = "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand";
const base = cx("inline-flex min-h-[42px] items-center justify-center gap-2 rounded-lg px-4 text-[13px] font-semibold transition duration-150 disabled:cursor-wait disabled:opacity-55 disabled:hover:translate-y-0", focus);

export const button = {
  primary: cx(base, "bg-brand text-white shadow-[0_7px_18px_rgba(8,118,108,0.15)] hover:-translate-y-px hover:bg-brand-dark"),
  dark: cx(base, "bg-deep text-white hover:-translate-y-px hover:bg-deep-2"),
  outline: cx(base, "border border-line bg-paper text-[#435c60] hover:-translate-y-px hover:border-mint hover:bg-brand-soft"),
  danger: cx(base, "border border-[#f0d0c1] bg-[#fff7f3] text-[#b55032] hover:-translate-y-px"),
  text: cx("inline-flex cursor-pointer items-center gap-1 border-0 bg-transparent px-1 py-1 text-[13px] font-semibold text-brand", focus),
  mini: cx("inline-flex min-h-[34px] cursor-pointer items-center rounded-lg border border-line bg-paper px-3 py-1.5 text-[11px] font-semibold text-brand transition hover:border-mint hover:bg-brand-soft disabled:cursor-wait disabled:opacity-55", focus),
};

export const panel = "rounded-2xl border border-line bg-paper p-6 shadow-[0_5px_18px_rgba(17,52,53,0.035)]";

export const table = {
  wrap: "overflow-x-auto rounded-2xl border border-line bg-paper shadow-[0_5px_18px_rgba(17,52,53,0.035)]",
  root: "w-full min-w-[700px] border-collapse text-[13px]",
  th: "h-12 border-b border-line bg-[#f4f8f6] px-4 text-left text-[11px] font-semibold text-muted",
  td: "border-b border-line px-4 py-4 align-middle text-[12px] text-ink",
};
