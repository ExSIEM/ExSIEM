/**
 * A page that can also be a tab of another page.
 *
 * Users, Security Audit Logs and Reference Sets were each a screen of their
 * own AND a weaker copy inside another screen (Roles had a second user list
 * and a second audit list; IOC Management had a second reference-set editor).
 * Two places to do one job, and they drifted: the copies missed fixes the
 * pages got. Now there is one implementation, and it is rendered either as a
 * page (its own header, the standard page body) or `embedded` as a tab (no
 * header; whatever the header carried — Add, Refresh — sits above the content).
 */
import type { ElementType, ReactNode } from "react";
import SIEMNavigation from "@/components/SIEMNavigation";
import { PageContainer } from "@/components/layout/PageContainer";

export function EmbeddableHeader({ embedded, title, icon, backTo, showBack, showRefresh, children }: {
  embedded: boolean; title: string; icon?: ElementType; backTo?: string; showBack?: boolean; showRefresh?: boolean; children?: ReactNode;
}) {
  if (!embedded) return <SIEMNavigation title={title} icon={icon as any} backTo={backTo} showBack={showBack} showRefresh={showRefresh}>{children}</SIEMNavigation>;
  return children ? <div className="flex flex-wrap items-center justify-end gap-2 px-4 pt-4 md:px-6" data-testid="embedded-actions">{children}</div> : null;
}

export function EmbeddableBody({ embedded, children }: { embedded: boolean; children: ReactNode }) {
  return embedded ? <div className="space-y-6">{children}</div> : <PageContainer wide>{children}</PageContainer>;
}
