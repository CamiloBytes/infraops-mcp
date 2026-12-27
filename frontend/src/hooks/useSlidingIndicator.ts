import { useCallback, useLayoutEffect, useRef, useState } from "react";

export type SlidingIndicatorRect = { left: number; top: number; width: number; height: number; ready: boolean };

export function useSlidingIndicator(activeKey: string | null, itemSignature: string) {
  const containerRef = useRef<HTMLElement | null>(null);
  const itemRefs = useRef(new Map<string, HTMLElement>());
  const [indicator, setIndicator] = useState<SlidingIndicatorRect>({ left: 0, top: 0, width: 0, height: 0, ready: false });

  const setItemRef = useCallback((key: string) => (node: HTMLElement | null) => {
    if (node) itemRefs.current.set(key, node);
    else itemRefs.current.delete(key);
  }, []);

  useLayoutEffect(() => {
    const update = () => {
      const container = containerRef.current;
      const item = activeKey ? itemRefs.current.get(activeKey) : null;
      if (!container || !item) {
        setIndicator((current) => current.ready ? { ...current, ready: false } : current);
        return;
      }
      const containerRect = container.getBoundingClientRect();
      const itemRect = item.getBoundingClientRect();
      const originLeft = containerRect.left + container.clientLeft;
      const originTop = containerRect.top + container.clientTop;
      const next = {
        left: itemRect.left - originLeft,
        top: itemRect.top - originTop,
        width: itemRect.width,
        height: itemRect.height,
        ready: true,
      };
      setIndicator((current) => (
        current.ready
        && Math.abs(current.left - next.left) < 0.5
        && Math.abs(current.top - next.top) < 0.5
        && Math.abs(current.width - next.width) < 0.5
        && Math.abs(current.height - next.height) < 0.5
      ) ? current : next);
    };

    update();
    const observer = new ResizeObserver(update);
    if (containerRef.current) observer.observe(containerRef.current);
    for (const element of itemRefs.current.values()) observer.observe(element);
    window.addEventListener("resize", update);
    return () => {
      observer.disconnect();
      window.removeEventListener("resize", update);
    };
  }, [activeKey, itemSignature]);

  return { containerRef, setItemRef, indicator };
}
