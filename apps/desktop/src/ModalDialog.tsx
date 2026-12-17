// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import { useEffect, useId, useRef, type KeyboardEvent as ReactKeyboardEvent, type ReactNode } from "react";
import { X } from "lucide-react";

const FOCUSABLE_SELECTOR = [
  'a[href]',
  'button:not([disabled])',
  'input:not([disabled]):not([type="hidden"])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  '[tabindex]:not([tabindex="-1"])',
].join(", ");

function visibleFocusables(container: HTMLElement): HTMLElement[] {
  return Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
    (el) => el.offsetParent !== null || el === document.activeElement,
  );
}

export type ModalDialogProps = {
  className?: string;
  eyebrow?: string;
  title: string;
  titleClassName?: string;
  ariaLabel?: string;
  closeLabel?: string;
  onClose?: () => void;
  children: ReactNode;
};

/**
 * Accessible modal dialog with WAI-ARIA dialog semantics, keyboard Tab focus
 * trapping, Escape dismissal (when dismissible), and focus restoration.
 */
export function ModalDialog({
  className = "generator-modal entry-editor",
  eyebrow,
  title,
  titleClassName,
  ariaLabel,
  closeLabel = "Close",
  onClose,
  children,
}: ModalDialogProps) {
  const titleId = useId();
  const panelRef = useRef<HTMLDivElement>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  // Capture the trigger before commit so child autoFocus inputs do not
  // overwrite document.activeElement before useEffect runs.
  const returnFocusRef = useRef<HTMLElement | null | undefined>(undefined);
  if (returnFocusRef.current === undefined) {
    returnFocusRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  }

  useEffect(() => {
    const previous = returnFocusRef.current;
    const panel = panelRef.current;
    if (panel && !panel.contains(document.activeElement)) {
      panel.focus({ preventScroll: true });
    }
    const onWindowKey = (event: KeyboardEvent) => {
      if (event.key === "Escape" && onCloseRef.current) {
        event.preventDefault();
        event.stopPropagation();
        onCloseRef.current();
      }
    };
    window.addEventListener("keydown", onWindowKey);
    return () => {
      window.removeEventListener("keydown", onWindowKey);
      if (previous && previous.isConnected) {
        previous.focus({ preventScroll: true });
      }
    };
  }, []);

  function onPanelKeyDown(event: ReactKeyboardEvent<HTMLDivElement>) {
    if (event.key !== "Tab") return;
    const panel = panelRef.current;
    if (!panel) return;
    event.preventDefault();
    const focusables = visibleFocusables(panel);
    if (focusables.length === 0) {
      panel.focus({ preventScroll: true });
      return;
    }
    const active = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const index = active ? focusables.indexOf(active) : -1;
    if (event.shiftKey) {
      const next = index <= 0 ? focusables[focusables.length - 1] : focusables[index - 1];
      next.focus();
    } else {
      const next = index < 0 || index >= focusables.length - 1 ? focusables[0] : focusables[index + 1];
      next.focus();
    }
  }

  return (
    <div className="modal-backdrop" onClick={onClose ? () => onClose() : undefined}>
      <div
        ref={panelRef}
        className={className}
        role="dialog"
        aria-modal="true"
        aria-label={ariaLabel}
        aria-labelledby={ariaLabel ? undefined : titleId}
        tabIndex={-1}
        onClick={(event) => event.stopPropagation()}
        onKeyDown={onPanelKeyDown}
      >
        <div className="modal-head">
          <div>
            {eyebrow && <p className="eyebrow">{eyebrow}</p>}
            <h2 id={titleId} className={titleClassName}>{title}</h2>
          </div>
          {onClose && (
            <button type="button" className="icon-button" aria-label={closeLabel} onClick={onClose}>
              <X size={18} aria-hidden="true" />
            </button>
          )}
        </div>
        {children}
      </div>
    </div>
  );
}
