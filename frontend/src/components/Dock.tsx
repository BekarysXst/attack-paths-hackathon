import type { ReactNode } from "react";
import { createPortal } from "react-dom";
import { useDock } from "../scene/stage";

export function Dock({ children }: { children: ReactNode }) {
  const slot = useDock();
  return slot ? createPortal(children, slot) : null;
}
