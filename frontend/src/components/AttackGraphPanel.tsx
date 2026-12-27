import { useMemo } from 'react';
import {
  Background,
  BackgroundVariant,
  Controls,
  Handle,
  MarkerType,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from '@xyflow/react';
import { Database, Globe, Server, Clock } from 'lucide-react';
import type { AttackStoryDetail, StoryGraphEdge, StoryGraphNode } from '../types';

interface AttackGraphPanelProps {
  story: AttackStoryDetail;
  selectedEdgeId: string | null;
  onSelectEdge: (edge: StoryGraphEdge | null) => void;
}

type SocNodeData = {
  ip: string;
  nodeType: StoryGraphNode['node_type'];
  alertCount: number;
  tactics: string[];
};

function SocHostNode({ data }: NodeProps<Node<SocNodeData>>) {
  const isAttacker = data.nodeType === 'attacker';
  const isCritical = data.nodeType === 'critical_asset';

  const borderColor = isAttacker
    ? 'var(--risk-critical-border)'
    : isCritical
      ? 'var(--risk-amber-border)'
      : 'var(--border-strong)';

  const iconBg = isAttacker
    ? 'var(--risk-critical-soft)'
    : isCritical
      ? 'var(--risk-amber-soft)'
      : 'var(--bg-elevated)';

  const iconColor = isAttacker
    ? 'var(--risk-critical)'
    : isCritical
      ? 'var(--risk-amber)'
      : 'var(--text-secondary)';

  const roleLabel = isAttacker
    ? 'External actor'
    : isCritical
      ? 'Critical asset'
      : 'Internal host';

  return (
    <div
      className="min-w-[168px] rounded-lg border bg-surface px-3 py-2.5"
      style={{ borderColor, boxShadow: '0 4px 16px rgba(0,0,0,0.35)' }}
    >
      <Handle id="left-tgt" type="target" position={Position.Left} className="!h-2 !w-2 !border-0 !bg-line-strong" />
      <Handle id="top-tgt" type="target" position={Position.Top} className="!h-1.5 !w-1.5 !border-0 !bg-transparent" />
      <Handle id="bottom-tgt" type="target" position={Position.Bottom} className="!h-1.5 !w-1.5 !border-0 !bg-transparent" />
      <div className="flex items-center gap-2.5">
        <div
          className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md"
          style={{ backgroundColor: iconBg, color: iconColor }}
        >
          {isAttacker ? (
            <Globe className="h-3.5 w-3.5" />
          ) : isCritical ? (
            <Database className="h-3.5 w-3.5" />
          ) : (
            <Server className="h-3.5 w-3.5" />
          )}
        </div>
        <div className="min-w-0">
          <div className="truncate font-mono text-xs font-medium text-ink tabular-nums">
            {data.ip}
          </div>
          <div className="text-[11px] text-muted">{roleLabel}</div>
        </div>
      </div>
      <div className="mt-2 flex items-center justify-between border-t border-line pt-1.5 text-[11px] text-muted">
        <span className="tabular-nums">
          <span className="font-mono">{data.alertCount}</span> alerts
        </span>
        <span>{data.tactics.length} {data.tactics.length === 1 ? 'tactic' : 'tactics'}</span>
      </div>
      <Handle id="right-src" type="source" position={Position.Right} className="!h-2 !w-2 !border-0 !bg-line-strong" />
      <Handle id="top-src" type="source" position={Position.Top} className="!h-1.5 !w-1.5 !border-0 !bg-transparent" />
      <Handle id="bottom-src" type="source" position={Position.Bottom} className="!h-1.5 !w-1.5 !border-0 !bg-transparent" />
    </div>
  );
}

const nodeTypes = { socHost: SocHostNode };

export function AttackGraphPanel({ story, selectedEdgeId, onSelectEdge }: AttackGraphPanelProps) {
  const { nodes, edges } = useMemo(() => {
    const attackers = story.graph_nodes.filter((n) => n.node_type === 'attacker');
    const internals = story.graph_nodes.filter((n) => n.node_type === 'internal_host');
    const criticals = story.graph_nodes.filter((n) => n.node_type === 'critical_asset');

    const laidOut: Node<SocNodeData>[] = [];
    const colGap = 360;
    const rowGap = 185;
    const nodeCol = new Map<string, number>();

    const placeColumn = (group: StoryGraphNode[], colIndex: number) => {
      const totalH = (group.length - 1) * rowGap;
      group.forEach((n, idx) => {
        nodeCol.set(n.id, colIndex);
        laidOut.push({
          id: n.id,
          type: 'socHost',
          position: { x: colIndex * colGap, y: idx * rowGap - totalH / 2 },
          data: {
            ip: n.ip,
            nodeType: n.node_type,
            alertCount: n.alert_count,
            tactics: n.tactics,
          },
        });
      });
    };

    const cols = [attackers, internals, criticals].filter((g) => g.length > 0);
    cols.forEach((group, idx) => placeColumn(group, idx));

    const flowEdges: Edge[] = story.graph_edges.map((e, i) => {
      const isSelected = selectedEdgeId === e.id;
      const isCritical = e.severity === 'critical' || e.tactic === 'Exfiltration' || e.tactic === 'Command & Control';
      const stroke = isSelected
        ? '#fafafa'
        : isCritical
          ? '#ef4444'
          : e.severity === 'high' || e.severity === 'medium'
            ? '#f59e0b'
            : '#10b981';

      const srcCol = nodeCol.get(e.source) ?? 0;
      const tgtCol = nodeCol.get(e.target) ?? 0;
      const isBackward = srcCol > tgtCol;
      const isSkipForward = tgtCol - srcCol >= 2;
      const isSameCol = srcCol === tgtCol;

      let sourceHandle = 'right-src';
      let targetHandle = 'left-tgt';
      let offset = 28;
      if (isBackward) {
        sourceHandle = 'bottom-src';
        targetHandle = 'bottom-tgt';
        offset = 56;
      } else if (isSkipForward) {
        sourceHandle = 'top-src';
        targetHandle = 'top-tgt';
        offset = 44;
      } else if (isSameCol) {
        sourceHandle = 'right-src';
        targetHandle = 'left-tgt';
      }

      return {
        id: e.id,
        source: e.source,
        target: e.target,
        sourceHandle,
        targetHandle,
        type: 'smoothstep',
        pathOptions: { borderRadius: 14, offset },
        label: `${e.tactic} (${e.alert_count})`,
        labelStyle: {
          fill: isSelected ? '#09090b' : '#fafafa',
          fontSize: 10,
          fontFamily: 'Inter, system-ui, sans-serif',
          fontWeight: 500,
        },
        labelBgStyle: {
          fill: isSelected ? '#fafafa' : '#18181b',
          fillOpacity: 0.96,
        },
        labelBgPadding: [6, 3] as [number, number],
        labelBgBorderRadius: 4,
        style: {
          stroke,
          strokeWidth: isSelected ? 2.5 : isCritical ? 1.8 : 1.4,
          strokeDasharray: isCritical ? '6 4' : undefined,
        },
        className: isCritical && !isSelected ? 'edge-animated-critical' : undefined,
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: stroke,
          width: 14,
          height: 14,
        },
        zIndex: isSelected ? 20 : i + 1,
      };
    });

    return { nodes: laidOut, edges: flowEdges };
  }, [story, selectedEdgeId]);

  return (
    <div className="flex h-full min-h-0 flex-col bg-canvas">
      {/* Top header */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line bg-surface px-4 py-2.5">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span className="font-mono text-xs text-muted tabular-nums">{story.story_id}</span>
            <h2 className="truncate text-sm font-semibold text-ink">{story.title}</h2>
          </div>
          <p className="text-xs text-muted tabular-nums">
            {story.unique_sources} source{story.unique_sources === 1 ? '' : 's'} to {story.unique_targets} host{story.unique_targets === 1 ? '' : 's'} over {story.duration_minutes} min (click an edge to isolate flows)
          </p>
        </div>

        <div className="flex items-center gap-3 text-[11px] text-muted">
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-critical" />
            Actor / critical edge
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-amber" />
            Asset / stage edge
          </span>
        </div>
      </div>

      {/* Interactive React Flow Canvas */}
      <div className="relative min-h-[260px] flex-1">
        <ReactFlow
          key={story.story_id}
          nodes={nodes}
          edges={edges}
          nodeTypes={nodeTypes}
          fitView
          fitViewOptions={{ padding: 0.24 }}
          nodesConnectable={false}
          proOptions={{ hideAttribution: true }}
          onEdgeClick={(_ev, edge) => {
            const matched = story.graph_edges.find((e) => e.id === edge.id) ?? null;
            onSelectEdge(selectedEdgeId === edge.id ? null : matched);
          }}
          onPaneClick={() => onSelectEdge(null)}
        >
          <Background variant={BackgroundVariant.Dots} gap={20} size={1} color="#27272a" />
          <Controls showInteractive={false} />
        </ReactFlow>

        {selectedEdgeId && (
          <button
            type="button"
            onClick={() => onSelectEdge(null)}
            className="absolute right-3 top-3 rounded-md border border-line-strong bg-elevated px-2.5 py-1 text-xs font-medium text-ink hover:bg-hover"
          >
            Clear edge filter
          </button>
        )}
      </div>

      {/* Bottom Horizontal Kill-Chain Timeline */}
      <div className="border-t border-line bg-surface px-4 py-3">
        <div className="mb-2 flex items-center justify-between">
          <div className="flex items-center gap-1.5 text-xs font-medium text-ink">
            <Clock className="h-3.5 w-3.5 text-muted" />
            Kill-chain progression timeline
          </div>
          <span className="text-[11px] text-muted tabular-nums">
            <span className="font-mono">{story.start_time.slice(11)}</span> to <span className="font-mono">{story.end_time.slice(11)}</span> UTC
          </span>
        </div>

        <div className="flex gap-2 overflow-x-auto pb-1">
          {story.timeline.map((ev, idx) => {
            const colorVar =
              ev.severity === 'critical'
                ? 'var(--risk-critical)'
                : ev.severity === 'high' || ev.severity === 'medium'
                  ? 'var(--risk-amber)'
                  : 'var(--risk-emerald)';
            return (
              <div
                key={ev.event_id}
                className="flex min-w-[168px] shrink-0 flex-col justify-between rounded-md border border-line bg-elevated px-2.5 py-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[11px] text-muted tabular-nums">
                    {String(idx + 1).padStart(2, '0')}
                  </span>
                  <span className="font-mono text-[11px] text-muted tabular-nums">
                    {ev.timestamp.slice(11)}
                  </span>
                </div>
                <div className="mt-1 text-xs font-medium" style={{ color: colorVar }}>
                  {ev.tactic}
                </div>
                <div className="mt-0.5 truncate font-mono text-[11px] text-ink-secondary tabular-nums">
                  {ev.destination_ip}:{ev.destination_port}
                </div>
                <div className="mt-1 flex items-center justify-between text-[11px] text-muted tabular-nums">
                  <span>{ev.alert_type}</span>
                  <span className="tabular-nums"><span className="font-mono">{ev.alert_count}</span>×</span>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
