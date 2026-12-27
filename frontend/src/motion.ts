export const motionEase = [0.22, 1, 0.36, 1] as [number, number, number, number];

export const slidingTransition = { duration: 0.34, ease: motionEase };

export const modalMotion = {
  initial: { opacity: 0, y: 10, scale: 0.98 },
  animate: { opacity: 1, y: 0, scale: 1 },
  transition: { duration: 0.2, ease: motionEase },
};

export const overlayMotion = {
  initial: { opacity: 0 },
  animate: { opacity: 1 },
  transition: { duration: 0.18, ease: "easeOut" as const },
};

export const pageMotion = {
  initial: { opacity: 0, y: 8 },
  animate: { opacity: 1, y: 0 },
  transition: { duration: 0.22, ease: "easeOut" as const },
};

export function listItemMotion(index: number) {
  return {
    initial: { opacity: 0, y: 8 },
    animate: { opacity: 1, y: 0 },
    transition: { duration: 0.2, delay: Math.min(index * 0.035, 0.18), ease: "easeOut" as const },
  };
}
