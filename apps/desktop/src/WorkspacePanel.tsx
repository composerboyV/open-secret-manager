// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import { useEffect, useId, useRef, type ReactNode } from "react";
import { X } from "lucide-react";

function useEscapeAndFocusRestore(
  panelRef: React.RefObject<HTMLElement | null>,
  onClose: () => void,
) {
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  // Capture trigger before commit so child autoFocus inputs do not overwrite activeElement.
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
      if (event.key !== "Escape") return;
      // Let any modal dialog layered above this panel handle Escape first.
      if (document.querySelector(".modal-backdrop")) return;
      event.preventDefault();
      event.stopPropagation();
      onCloseRef.current();
    };
    window.addEventListener("keydown", onWindowKey);
    return () => {
      window.removeEventListener("keydown", onWindowKey);
      const active = document.activeElement;
      const focusWasInside = !active || active === document.body || (panel ? panel.contains(active) : false);
      if (focusWasInside && previous && previous.isConnected && !document.querySelector(".modal-backdrop")) {
        previous.focus({ preventScroll: true });
      }
    };
  }, [panelRef]);
}

export type WorkspacePanelProps = {
  view: string;
  eyebrow: string;
  title: string;
  closeLabel: string;
  onClose: () => void;
  children: ReactNode;
};

/**
 * Spacious dedicated workspace view rendered inside `.content-pane` for
 * multi-section tools (Settings, Devices & sync, Recently deleted, Backup,
 * Archive, Browser, Import, Export).
 */
export function WorkspacePanel({
  view,
  eyebrow,
  title,
  closeLabel,
  onClose,
  children,
}: WorkspacePanelProps) {
  const titleId = useId();
  const panelRef = useRef<HTMLElement>(null);
  useEscapeAndFocusRestore(panelRef, onClose);

  return (
    <section
      ref={panelRef}
      className="workspace-view"
      data-view={view}
      aria-labelledby={titleId}
      tabIndex={-1}
    >
      <div className="workspace-view-inner">
        <div className="workspace-view-head">
          <div>
            <p className="eyebrow">{eyebrow}</p>
            <h2 id={titleId}>{title}</h2>
          </div>
          <button type="button" className="view-close-button" onClick={onClose}>
            <X size={15} aria-hidden="true" />
            <span>{closeLabel}</span>
          </button>
        </div>
        {children}
      </div>
    </section>
  );
}

export type InlineEditorPanelProps = {
  eyebrow: string;
  title: string;
  closeLabel: string;
  onClose: () => void;
  children: ReactNode;
};

/**
 * Inline Create / Edit item panel rendered inside `.detail-column` beside the
 * vault item list, keeping the `.entry-editor` surface spacious and keyboard-friendly.
 */
export function InlineEditorPanel({
  eyebrow,
  title,
  closeLabel,
  onClose,
  children,
}: InlineEditorPanelProps) {
  const titleId = useId();
  const panelRef = useRef<HTMLElement>(null);
  useEscapeAndFocusRestore(panelRef, onClose);

  return (
    <section
      ref={panelRef}
      className="entry-editor inline-editor"
      aria-labelledby={titleId}
      tabIndex={-1}
    >
      <div className="inline-editor-head">
        <div>
          <p className="eyebrow">{eyebrow}</p>
          <h2 id={titleId}>{title}</h2>
        </div>
        <button
          type="button"
          className="icon-button bordered"
          aria-label={closeLabel}
          title={closeLabel}
          onClick={onClose}
        >
          <X size={17} aria-hidden="true" />
        </button>
      </div>
      {children}
    </section>
  );
}
