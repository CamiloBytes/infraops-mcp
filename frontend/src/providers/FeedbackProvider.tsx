import { createContext, useCallback, useContext, useMemo, useRef, useState, type FormEvent, type ReactNode } from "react";
import * as AlertDialog from "@radix-ui/react-alert-dialog";
import * as Dialog from "@radix-ui/react-dialog";
import { motion } from "motion/react";
import { Toaster, toast as sonnerToast } from "sonner";
import { Button } from "../atoms/Button";
import { Field } from "../atoms/Field";
import { Input } from "../atoms/Input";
import { TextArea } from "../atoms/TextArea";
import { modalMotion, overlayMotion } from "../motion";
import { cx } from "../ui";

export type ToastTone = "success" | "error" | "info";

export type ToastOptions = {
  description?: string;
  tone?: ToastTone;
};

export type ConfirmOptions = {
  title: string;
  description?: string;
  confirmLabel?: string;
  cancelLabel?: string;
  tone?: "default" | "danger";
};

export type PromptOptions = {
  title: string;
  description?: string;
  label: string;
  placeholder?: string;
  initialValue?: string;
  multiline?: boolean;
  required?: boolean;
  maxLength?: number;
  confirmLabel?: string;
  cancelLabel?: string;
  validate?: (value: string) => string | undefined;
};

type FeedbackContextValue = {
  toast: (message: string, options?: ToastOptions) => void;
  confirm: (options: ConfirmOptions) => Promise<boolean>;
  prompt: (options: PromptOptions) => Promise<string | null>;
};

const FeedbackContext = createContext<FeedbackContextValue | null>(null);

export function useFeedback(): FeedbackContextValue {
  const context = useContext(FeedbackContext);
  if (!context) throw new Error("useFeedback debe usarse dentro de FeedbackProvider");
  return context;
}

export function FeedbackProvider({ children }: { children: ReactNode }) {
  const [confirmState, setConfirmState] = useState<ConfirmOptions | null>(null);
  const confirmResolver = useRef<((value: boolean) => void) | null>(null);
  const [promptState, setPromptState] = useState<PromptOptions | null>(null);
  const promptResolver = useRef<((value: string | null) => void) | null>(null);
  const [promptValue, setPromptValue] = useState("");
  const [promptError, setPromptError] = useState("");

  const toast = useCallback((message: string, options: ToastOptions = {}) => {
    const toastOptions = {
      description: options.description,
      duration: options.tone === "error" ? 5000 : 3600,
    };
    if (options.tone === "error") sonnerToast.error(message, toastOptions);
    else if (options.tone === "info") sonnerToast.message(message, toastOptions);
    else sonnerToast.success(message, toastOptions);
  }, []);

  const confirm = useCallback((options: ConfirmOptions) => new Promise<boolean>((resolve) => {
    confirmResolver.current?.(false);
    confirmResolver.current = resolve;
    setConfirmState(options);
  }), []);

  const settleConfirm = useCallback((value: boolean) => {
    const resolve = confirmResolver.current;
    confirmResolver.current = null;
    setConfirmState(null);
    resolve?.(value);
  }, []);

  const prompt = useCallback((options: PromptOptions) => new Promise<string | null>((resolve) => {
    promptResolver.current?.(null);
    promptResolver.current = resolve;
    setPromptError("");
    setPromptValue(options.initialValue ?? "");
    setPromptState(options);
  }), []);

  const settlePrompt = useCallback((value: string | null) => {
    const resolve = promptResolver.current;
    promptResolver.current = null;
    setPromptState(null);
    setPromptError("");
    setPromptValue("");
    resolve?.(value);
  }, []);

  function submitPrompt(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!promptState) return;
    const value = promptValue.trim();
    if (promptState.required && !value) {
      setPromptError("Este campo es obligatorio.");
      return;
    }
    const validation = promptState.validate?.(value);
    if (validation) {
      setPromptError(validation);
      return;
    }
    settlePrompt(value);
  }

  const value = useMemo<FeedbackContextValue>(() => ({ toast, confirm, prompt }), [toast, confirm, prompt]);

  return (
    <FeedbackContext.Provider value={value}>
      {children}

      <AlertDialog.Root open={confirmState !== null} onOpenChange={(open) => { if (!open) settleConfirm(false); }}>
        <AlertDialog.Portal>
          <AlertDialog.Overlay asChild>
            <motion.div {...overlayMotion} className="fixed inset-0 z-40 bg-[rgba(9,29,34,0.65)] backdrop-blur-md" />
          </AlertDialog.Overlay>
          <AlertDialog.Content asChild>
            <div className="fixed inset-0 z-50 grid place-items-center overflow-y-auto p-4">
              {confirmState && (
                <motion.div {...modalMotion} className="w-[min(460px,100%)] rounded-2xl border border-line bg-paper p-6 shadow-[0_30px_100px_rgba(9,29,34,0.34)] focus:outline-none">
                  <AlertDialog.Title className="m-0 font-display text-xl font-bold tracking-tight text-ink">
                    {confirmState.title}
                  </AlertDialog.Title>
                  <AlertDialog.Description className={cx("mt-2 text-[13px] leading-relaxed", confirmState.description ? "text-muted" : "sr-only")}>
                    {confirmState.description ?? confirmState.title}
                  </AlertDialog.Description>
                  <div className="mt-6 flex flex-wrap justify-end gap-2 border-t border-line pt-4">
                    <Button variant="outline" onClick={() => settleConfirm(false)}>
                      {confirmState.cancelLabel ?? "Cancelar"}
                    </Button>
                    <Button
                      variant={confirmState.tone === "danger" ? "danger" : "primary"}
                      onClick={() => settleConfirm(true)}
                    >
                      {confirmState.confirmLabel ?? "Confirmar"}
                    </Button>
                  </div>
                </motion.div>
              )}
            </div>
          </AlertDialog.Content>
        </AlertDialog.Portal>
      </AlertDialog.Root>

      <Dialog.Root open={promptState !== null} onOpenChange={(open) => { if (!open) settlePrompt(null); }}>
        <Dialog.Portal>
          <Dialog.Overlay asChild>
            <motion.div {...overlayMotion} className="fixed inset-0 z-40 bg-[rgba(9,29,34,0.65)] backdrop-blur-md" />
          </Dialog.Overlay>
          <Dialog.Content asChild>
            <div className="fixed inset-0 z-50 grid place-items-center overflow-y-auto p-4">
              {promptState && (
                <motion.div {...modalMotion} className="w-[min(500px,100%)] rounded-2xl border border-line bg-paper p-6 shadow-[0_30px_100px_rgba(9,29,34,0.34)] focus:outline-none">
                  <form onSubmit={submitPrompt} className="space-y-4">
                    <div>
                      <Dialog.Title className="m-0 font-display text-xl font-bold tracking-tight text-ink">
                        {promptState.title}
                      </Dialog.Title>
                      <Dialog.Description className={cx("mt-1 text-[12px] leading-relaxed", promptState.description ? "text-muted" : "sr-only")}>
                        {promptState.description ?? promptState.title}
                      </Dialog.Description>
                    </div>
                    <Field label={promptState.label} error={promptError || undefined}>
                      {promptState.multiline ? (
                        <TextArea
                          rows={3}
                          autoFocus
                          value={promptValue}
                          maxLength={promptState.maxLength}
                          placeholder={promptState.placeholder}
                          onChange={(event) => {
                            setPromptValue(event.target.value);
                            if (promptError) setPromptError("");
                          }}
                        />
                      ) : (
                        <Input
                          autoFocus
                          value={promptValue}
                          maxLength={promptState.maxLength}
                          placeholder={promptState.placeholder}
                          onChange={(event) => {
                            setPromptValue(event.target.value);
                            if (promptError) setPromptError("");
                          }}
                        />
                      )}
                    </Field>
                    <div className="flex flex-wrap justify-end gap-2 border-t border-line pt-4">
                      <Button type="button" variant="outline" onClick={() => settlePrompt(null)}>
                        {promptState.cancelLabel ?? "Cancelar"}
                      </Button>
                      <Button type="submit">{promptState.confirmLabel ?? "Aceptar"}</Button>
                    </div>
                  </form>
                </motion.div>
              )}
            </div>
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>

      <Toaster
        position="bottom-right"
        closeButton
        toastOptions={{
          style: {
            background: "#ffffff",
            color: "#17313a",
            border: "1px solid #d9e5e1",
            borderRadius: "12px",
            boxShadow: "0 12px 30px rgba(17,52,53,0.16)",
            fontSize: "12px",
          },
        }}
      />
    </FeedbackContext.Provider>
  );
}
