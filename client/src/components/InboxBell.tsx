/**
 * The top-bar bell is a personal inbox.
 *
 * It used to be a link to the offense queue with an amber dot whenever ANY
 * active offense existed — a tenant-wide fact, the same for every analyst on
 * the shift. Nothing told you that a case had been handed to YOU, that the
 * manager had answered the question YOU raised on a case, or that a case of
 * YOURS was four hours from its SLA. Those live in user_notifications now
 * (server/userNotifications.ts) and this is where they are read.
 *
 * The bell shows the unread count; the menu lists the latest rows with a link
 * each. Opening one marks it read and navigates; "Mark all read" clears the
 * lot. The queue signal is kept, not dropped: the last row of the menu is the
 * active-offense count and opens the queue, and the amber dot still shows when
 * offenses are active and nothing is unread.
 *
 * Polled once a minute — the shell's QueryClient has no refetch-on-focus and
 * no default interval, so without one the count would be whatever it read
 * when the tab was opened, for the whole shift.
 */
import { useLocation } from "wouter";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bell, CheckCheck, Inbox, ShieldAlert } from "lucide-react";
import { cn } from "@/lib/utils";
import { apiRequest } from "@/lib/queryClient";
import { timeAgo } from "@/lib/safeDate";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";

/** The key is the request URL (the default queryFn joins the key). */
export const INBOX_QUERY_KEY = "/api/me/notifications?limit=15";
export const INBOX_POLL_MS = 60_000;

export interface InboxItem {
  id: string;
  kind: string;
  title: string;
  body: string | null;
  href: string | null;
  readAt: string | null;
  createdAt: string;
}
interface InboxResponse { items: InboxItem[]; unread: number }

const KIND_LABEL: Record<string, string> = {
  case_assigned: "Case",
  offense_assigned: "Offense",
  info_request_answered: "Answer",
  case_sla_warning: "SLA",
  case_sla_breached: "SLA",
};

export function InboxBell({ activeOffenses, offenseQueueHref }: { activeOffenses: number; offenseQueueHref: string }) {
  const [, navigate] = useLocation();
  const queryClient = useQueryClient();
  const { data } = useQuery<InboxResponse>({
    queryKey: [INBOX_QUERY_KEY],
    refetchInterval: INBOX_POLL_MS,
    staleTime: 30_000,
    retry: false,
  });
  const unread = data?.unread ?? 0;
  const items = data?.items ?? [];
  const refresh = () => queryClient.invalidateQueries({ queryKey: [INBOX_QUERY_KEY] });

  const markOne = useMutation({
    mutationFn: (id: string) => apiRequest(`/api/me/notifications/${id}/read`, "POST"),
    onSettled: refresh,
  });
  const markAll = useMutation({
    mutationFn: () => apiRequest("/api/me/notifications/read-all", "POST"),
    onSettled: refresh,
  });

  const open = (n: InboxItem) => {
    if (!n.readAt) markOne.mutate(n.id);
    if (n.href) navigate(n.href);
  };

  const label = unread > 0
    ? `${unread} unread notification${unread === 1 ? "" : "s"}`
    : activeOffenses > 0
      ? `No unread notifications — ${activeOffenses} active offense${activeOffenses === 1 ? "" : "s"} in the queue`
      : "No unread notifications";

  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <button
          type="button"
          className="relative flex items-center rounded-sm outline-none focus-visible:ring-2 focus-visible:ring-sky-500"
          title={label}
          aria-label={label}
          data-testid="inbox-bell"
        >
          <Bell className="h-4 w-4 text-muted-foreground hover:text-foreground transition-colors" />
          {unread > 0 ? (
            <span
              className="absolute -top-1.5 -right-2 min-w-[1rem] h-4 px-1 rounded-full bg-sky-500 text-white text-[10px] font-bold leading-4 text-center"
              data-testid="inbox-unread-count"
            >
              {unread > 99 ? "99+" : unread}
            </span>
          ) : activeOffenses > 0 ? (
            <span className="absolute -top-1 -right-1 h-2 w-2 rounded-full bg-amber-500" data-testid="active-offense-dot" />
          ) : null}
        </button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-80 max-h-[70vh] overflow-y-auto">
        <div className="flex items-center justify-between px-2 py-1.5">
          <DropdownMenuLabel className="p-0 text-xs uppercase tracking-wide text-muted-foreground">
            Inbox{unread > 0 ? ` · ${unread} unread` : ""}
          </DropdownMenuLabel>
          <button
            type="button"
            className="flex items-center gap-1 text-[11px] text-muted-foreground hover:text-foreground disabled:opacity-40"
            disabled={unread === 0 || markAll.isPending}
            onClick={(e) => { e.preventDefault(); markAll.mutate(); }}
            data-testid="inbox-mark-all-read"
          >
            <CheckCheck className="h-3 w-3" /> Mark all read
          </button>
        </div>
        <DropdownMenuSeparator />
        {items.length === 0 ? (
          <div className="flex items-center gap-2 px-2 py-3 text-xs text-muted-foreground" data-testid="inbox-empty">
            <Inbox className="h-3.5 w-3.5" /> Nothing for you yet — assignments, answers and SLA warnings land here.
          </div>
        ) : items.map((n) => (
          <DropdownMenuItem
            key={n.id}
            className={cn("flex flex-col items-start gap-0.5 cursor-pointer", !n.readAt && "bg-sky-500/5")}
            onSelect={() => open(n)}
            data-testid={`inbox-item-${n.kind}`}
            data-unread={n.readAt ? "false" : "true"}
          >
            <div className="flex w-full items-center gap-2">
              <span className={cn("h-1.5 w-1.5 rounded-full shrink-0", n.readAt ? "bg-transparent" : "bg-sky-500")} />
              <span className="text-[10px] uppercase tracking-wide text-muted-foreground">{KIND_LABEL[n.kind] ?? n.kind}</span>
              <span className="ml-auto text-[10px] text-muted-foreground">{timeAgo(n.createdAt)}</span>
            </div>
            <span className={cn("text-xs leading-snug", !n.readAt && "font-medium")}>{n.title}</span>
            {n.body && <span className="text-[11px] text-muted-foreground line-clamp-2">{n.body}</span>}
          </DropdownMenuItem>
        ))}
        <DropdownMenuSeparator />
        <DropdownMenuItem
          className="flex items-center gap-2 cursor-pointer text-xs"
          onSelect={() => navigate(offenseQueueHref)}
          data-testid="active-offense-queue-link"
        >
          <ShieldAlert className={cn("h-3.5 w-3.5", activeOffenses > 0 ? "text-amber-500" : "text-muted-foreground")} />
          {activeOffenses > 0
            ? `${activeOffenses} active offense${activeOffenses === 1 ? "" : "s"} in the queue`
            : "Offense queue — nothing active"}
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
