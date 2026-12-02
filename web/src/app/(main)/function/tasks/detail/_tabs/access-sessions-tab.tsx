"use client";

import * as React from "react";

import { Link2Icon, ShieldBanIcon, ShieldXIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Separator } from "@/components/ui/separator";
import { Skeleton } from "@/components/ui/skeleton";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { AccessSessionNode } from "@/lib/types";

// Access sessions tab (postex P1/P2 chain view): the task's recorded access
// handles grouped by asset, plus the derivation chain tree ({"derived_from"}
// links — credential reuse). Read-only + revoke: the only mutation is the
// existing revoke endpoint; revoking a handle also fails closed every session
// derived from it at use time. No secret values ever reach this tab — rows
// carry references and metadata only.
export function AccessSessionsTab({ taskId }: { taskId: string }) {
  const [sessions, setSessions] = React.useState<AccessSessionNode[] | null>(null);
  const [error, setError] = React.useState("");
  const [revoking, setRevoking] = React.useState<number | null>(null);

  const load = React.useCallback(() => {
    api
      .taskAccessSessionGraph(taskId)
      .then((r) => {
        setSessions(r.sessions);
        setError("");
      })
      .catch((e) => setError((e as Error).message));
  }, [taskId]);

  React.useEffect(() => {
    load();
    // Workers record and derive handles mid-task; a light poll keeps the tab current.
    const stopPolling = setVisibleInterval(load, 15000);
    return stopPolling;
  }, [load]);

  async function revoke(node: AccessSessionNode) {
    const question = t(
      'Revoke access session "{label}"? Every session derived from it also fails closed at use time.',
      { label: node.label },
    );
    if (!window.confirm(question)) return;
    setRevoking(node.id);
    try {
      await api.revokeAccessSession(taskId, node.id);
      toast.success(t("Access session revoked"));
      load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setRevoking(null);
    }
  }

  const byId = React.useMemo(() => new Map((sessions ?? []).map((n) => [n.id, n])), [sessions]);
  // Chain-tree order: roots first (derived_from = 0, or a parent missing from
  // the listing), then their descendants depth-first, in id order.
  const tree = React.useMemo(() => {
    const list = sessions ?? [];
    const kids = new Map<number, AccessSessionNode[]>();
    const roots: AccessSessionNode[] = [];
    for (const n of list) {
      const parent = n.derived_from > 0 ? byId.get(n.derived_from) : undefined;
      if (parent) {
        const bucket = kids.get(parent.id) ?? [];
        bucket.push(n);
        kids.set(parent.id, bucket);
      } else {
        roots.push(n);
      }
    }
    const flat: { node: AccessSessionNode; depth: number }[] = [];
    const walk = (nodes: AccessSessionNode[], depth: number) => {
      for (const n of nodes.slice().sort((a, b) => a.id - b.id)) {
        flat.push({ node: n, depth });
        walk(kids.get(n.id) ?? [], depth + 1);
      }
    };
    walk(roots, 0);
    return flat;
  }, [sessions, byId]);

  // Node list grouped by asset: label of the linked asset, unlinked rows last.
  const groups = React.useMemo(() => {
    const list = sessions ?? [];
    const map = new Map<string, AccessSessionNode[]>();
    for (const n of list) {
      const key = n.asset_label || (n.asset_id ? `#${n.asset_id}` : "");
      const bucket = map.get(key) ?? [];
      bucket.push(n);
      map.set(key, bucket);
    }
    return [...map.entries()].sort((a, b) => {
      if ((a[0] === "") !== (b[0] === "")) return a[0] === "" ? 1 : -1;
      return a[0].localeCompare(b[0]);
    });
  }, [sessions]);

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("Access sessions")}</CardTitle>
        <CardDescription>
          {t(
            "Access handles recorded for this task, grouped by asset, with their derivation chains. Read-only except revoke — revoking a handle immediately invalidates further use of it and of everything derived from it.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {error ? <p className="text-destructive text-sm">{error}</p> : null}
        {sessions === null ? (
          <Skeleton className="h-24 w-full" />
        ) : sessions.length === 0 ? (
          <Empty>
            <EmptyHeader>
              <EmptyTitle>{t("No access sessions")}</EmptyTitle>
              <EmptyDescription>
                {t("Nothing recorded yet. Handles appear here when the agent records them with record_access.")}
              </EmptyDescription>
            </EmptyHeader>
          </Empty>
        ) : (
          <>
            {/* Chain tree: one indented list rooted at the handles nothing derives from. */}
            <div className="flex flex-col gap-1">
              <h3 className="text-muted-foreground text-sm font-medium">{t("Chain tree")}</h3>
              {tree.map(({ node, depth }) => (
                <SessionRow
                  key={node.id}
                  node={node}
                  depth={depth}
                  revoking={revoking === node.id}
                  onRevoke={() => revoke(node)}
                />
              ))}
            </div>
            <Separator />
            {/* Node list grouped by asset. */}
            <div className="flex flex-col gap-4">
              <h3 className="text-muted-foreground text-sm font-medium">{t("By asset")}</h3>
              {groups.map(([asset, nodes]) => (
                <div key={asset || "none"} className="flex flex-col gap-1">
                  <div className="flex items-center gap-2">
                    {asset ? (
                      <code className="text-sm font-medium">{asset}</code>
                    ) : (
                      <span className="text-muted-foreground text-sm">{t("No linked asset")}</span>
                    )}
                    <Badge variant="outline">{t("{count} sessions", { count: nodes.length })}</Badge>
                  </div>
                  {nodes.map((node) => (
                    <SessionRow
                      key={node.id}
                      node={node}
                      depth={0}
                      revoking={revoking === node.id}
                      onRevoke={() => revoke(node)}
                    />
                  ))}
                </div>
              ))}
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}

// SessionRow renders one handle: kind badge, label, state badges (revoked /
// expired / unreadable expiry), usage counts and the derived_from link.
function SessionRow({
  node,
  depth,
  revoking,
  onRevoke,
}: {
  node: AccessSessionNode;
  depth: number;
  revoking: boolean;
  onRevoke: () => void;
}) {
  const expired =
    !!node.expires_at && !Number.isNaN(Date.parse(node.expires_at)) && Date.parse(node.expires_at) < Date.now();
  const neverUsed = node.usage.applied === 0 && node.usage.refused === 0;
  return (
    <div className="flex flex-wrap items-center gap-2 py-1.5" style={{ paddingLeft: depth * 24 }}>
      {depth > 0 ? (
        <span aria-hidden className="text-muted-foreground text-xs">
          └
        </span>
      ) : null}
      <code className="text-sm font-medium">#{node.id}</code>
      <span className="text-sm">{node.label}</span>
      <Badge variant="secondary">{t(node.kind)}</Badge>
      {node.revoked ? (
        <Badge variant="destructive">
          <ShieldBanIcon /> {t("revoked")}
        </Badge>
      ) : null}
      {expired ? <Badge variant="destructive">{t("expired")}</Badge> : null}
      {node.expiry_unreadable ? <Badge variant="destructive">{t("expiry unreadable")}</Badge> : null}
      {!node.revoked && !expired && node.expires_at && !Number.isNaN(Date.parse(node.expires_at)) ? (
        <span className="text-muted-foreground text-xs">
          {t("expires {date}", { date: new Date(node.expires_at).toLocaleString(intlLocale) })}
        </span>
      ) : null}
      {node.derived_from > 0 ? (
        <span className="text-muted-foreground inline-flex items-center gap-1 text-xs">
          <Link2Icon className="size-3" />
          {t("derived from #{id}", { id: node.derived_from })}
        </span>
      ) : null}
      <span className="text-muted-foreground text-xs">
        {neverUsed
          ? t("never used")
          : t("{applied} applied / {refused} refused", { applied: node.usage.applied, refused: node.usage.refused })}
      </span>
      <div className="ml-auto">
        {node.revoked ? null : (
          <Button size="sm" variant="outline" disabled={revoking} onClick={onRevoke} aria-label={t("Revoke session")}>
            <ShieldXIcon /> {t("Revoke")}
          </Button>
        )}
      </div>
    </div>
  );
}
