import { useEffect, useRef, useState } from "react";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import { z } from "zod";
import "@xterm/xterm/css/xterm.css";

const incomingMessage = z.discriminatedUnion("type", [
  z.object({ type: z.literal("ready") }),
  z.object({ type: z.literal("data"), data: z.string() }),
  z.object({ type: z.literal("error"), message: z.string() }),
]);

const indicator: Record<string, string> = {
  connecting: "bg-[#cfa66c]",
  ready: "bg-[#70d3a8]",
  closed: "bg-[#879da0]",
  error: "bg-[#de8a78]",
};

export function ServerTerminal({ serverId, onClose }: { serverId: string; onClose: () => void }) {
  const host = useRef<HTMLDivElement>(null);
  const [status, setStatus] = useState<"connecting" | "ready" | "closed" | "error">("connecting");
  const [message, setMessage] = useState("Abriendo sesión SSH…");

  useEffect(() => {
    if (!host.current) return;
    const terminal = new Terminal({
      cursorBlink: true,
      fontFamily: '"Cascadia Code", "Consolas", monospace',
      fontSize: 13,
      lineHeight: 1.35,
      scrollback: 2000,
      theme: { background: "#10242b", foreground: "#dceae6", cursor: "#a9e8cf", selectionBackground: "#2c625c" },
    });
    const fit = new FitAddon();
    terminal.loadAddon(fit);
    terminal.open(host.current);
    fit.fit();

    const url = new URL("/api/terminal", window.location.href);
    url.protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    url.searchParams.set("serverId", serverId);
    const socket = new WebSocket(url);
    let ready = false;
    let disposed = false;
    const sendResize = () => {
      fit.fit();
      if (ready && socket.readyState === WebSocket.OPEN) {
        socket.send(JSON.stringify({ type: "resize", cols: terminal.cols, rows: terminal.rows }));
      }
    };
    const observer = new ResizeObserver(sendResize);
    observer.observe(host.current);
    const input = terminal.onData((data) => {
      if (ready && socket.readyState === WebSocket.OPEN) socket.send(JSON.stringify({ type: "input", data }));
    });
    socket.onmessage = (event) => {
      let payload: unknown;
      try { payload = JSON.parse(String(event.data)); }
      catch { return; }
      const parsed = incomingMessage.safeParse(payload);
      if (!parsed.success || disposed) return;
      if (parsed.data.type === "data") terminal.write(parsed.data.data);
      else if (parsed.data.type === "ready") {
        ready = true;
        setStatus("ready");
        setMessage("Conectado");
        sendResize();
        terminal.focus();
      } else {
        setStatus("error");
        setMessage(parsed.data.message);
      }
    };
    socket.onerror = () => {
      if (!disposed) { setStatus("error"); setMessage("No se pudo establecer el canal de terminal."); }
    };
    socket.onclose = () => {
      ready = false;
      if (!disposed) {
        setStatus((current) => current === "error" ? current : "closed");
        setMessage((current) => current === "Conectado" ? "Sesión terminada" : current);
      }
    };
    return () => {
      disposed = true;
      observer.disconnect();
      input.dispose();
      socket.close();
      terminal.dispose();
    };
  }, [serverId]);

  return (
    <div className="overflow-hidden rounded-xl border border-[#29464b] bg-[#10242b] shadow-[0_12px_28px_rgba(12,37,42,0.12)]">
      <div className="flex min-h-12 flex-wrap items-center justify-between gap-3 border-b border-[#315058] px-4 py-2.5 text-[12px] text-[#dceae6]">
        <div className="flex items-center gap-2.5">
          <span className={`size-2 rounded-full ${indicator[status]}`} aria-hidden="true" />
          <strong className="text-[12px] font-bold">Terminal SSH</strong>
          <span role="status" className="text-[#a5c1ba]">{message}</span>
        </div>
        <button type="button" className="rounded-md border border-[#46626a] px-2.5 py-1 text-[11px] text-[#dceae6] transition hover:bg-[#25434b]" onClick={onClose}>Cerrar terminal</button>
      </div>
      <div ref={host} className="h-[min(430px,52vh)] min-h-[240px] px-3.5 py-3" aria-label="Terminal interactiva del servidor" />
    </div>
  );
}
