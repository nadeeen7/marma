import { GitBranch } from 'lucide-react'
import { useMemo } from 'react'
import { useNavigate } from 'react-router-dom'
import ReactFlow, {
  Background,
  Controls,
  Handle,
  MarkerType,
  Position,
  type Edge,
  type Node,
  type NodeProps,
} from 'reactflow'
import 'reactflow/dist/style.css'

import { EmptyState } from '@/components/EmptyState'
import { SeverityBadge } from '@/components/SeverityBadge'
import type { AttackChainEdge, AttackChainNode, Severity } from '@/lib/api'
import { cn } from '@/lib/utils'

const SEVERITY_BORDER: Record<Severity, string> = {
  critical: 'border-severity-critical-border bg-severity-critical-bg/40',
  high: 'border-severity-high-border bg-severity-high-bg/40',
  medium: 'border-severity-medium-border bg-severity-medium-bg/40',
  low: 'border-severity-low-border bg-severity-low-bg/40',
  info: 'border-severity-info-border bg-severity-info-bg/40',
}

function FindingChainNode({ data }: NodeProps<AttackChainNode>) {
  return (
    <div
      className={cn(
        'w-64 cursor-pointer rounded-xl border bg-card p-3 shadow-sm transition-all duration-150 hover:border-primary hover:shadow-md',
        SEVERITY_BORDER[data.severity],
      )}
    >
      <Handle type="target" position={Position.Left} className="!bg-primary" />
      <div className="flex items-center justify-between gap-2">
        <SeverityBadge severity={data.severity} />
        <span className="truncate font-mono text-[10px] text-muted-foreground">
          {data.check_id}
        </span>
      </div>
      <p className="mt-2 line-clamp-2 text-xs font-semibold text-foreground">{data.title}</p>
      {data.path && (
        <p className="mt-1 truncate font-mono text-[11px] text-muted-foreground">
          {data.method ? `${data.method} ` : ''}
          {data.path}
        </p>
      )}
      <Handle type="source" position={Position.Right} className="!bg-primary" />
    </div>
  )
}

const NODE_TYPES = { finding: FindingChainNode }

interface AttackChainGraphProps {
  nodes: AttackChainNode[]
  edges: AttackChainEdge[]
}

export function AttackChainGraph({ nodes, edges }: AttackChainGraphProps) {
  const navigate = useNavigate()

  const { flowNodes, flowEdges } = useMemo(() => {
    // Compute horizontal layer depth from incoming edges (DAG longest path, cycle-safe).
    const incomingCount = new Map<string, number>()
    const adj = new Map<string, string[]>()
    for (const n of nodes) {
      incomingCount.set(n.id, 0)
      adj.set(n.id, [])
    }
    for (const e of edges) {
      adj.get(e.source)?.push(e.target)
      incomingCount.set(e.target, (incomingCount.get(e.target) ?? 0) + 1)
    }

    const depth = new Map<string, number>()
    const queue: string[] = []
    for (const n of nodes) {
      if ((incomingCount.get(n.id) ?? 0) === 0) {
        depth.set(n.id, 0)
        queue.push(n.id)
      }
    }
    while (queue.length > 0) {
      const curr = queue.shift()!
      const currDepth = depth.get(curr) ?? 0
      for (const nxt of adj.get(curr) ?? []) {
        const nextDepth = Math.max(depth.get(nxt) ?? 0, currDepth + 1)
        if (nextDepth <= nodes.length) {
          depth.set(nxt, nextDepth)
          queue.push(nxt)
        }
      }
    }

    const byLayer = new Map<number, AttackChainNode[]>()
    for (const n of nodes) {
      const layer = depth.get(n.id) ?? 0
      const list = byLayer.get(layer) ?? []
      list.push(n)
      byLayer.set(layer, list)
    }

    const builtNodes: Array<Node<AttackChainNode>> = []
    for (const [layer, layerNodes] of byLayer.entries()) {
      layerNodes.forEach((n, idx) => {
        builtNodes.push({
          id: n.id,
          type: 'finding',
          position: { x: layer * 620 + 32, y: idx * 168 + 32 },
          data: n,
        })
      })
    }

    const builtEdges: Edge[] = edges.map((e) => ({
      id: e.id,
      source: e.source,
      target: e.target,
      label: e.reason,
      animated: true,
      markerEnd: { type: MarkerType.ArrowClosed, color: 'var(--primary)' },
      style: { stroke: 'var(--primary)', strokeWidth: 1.75 },
      labelStyle: {
        fill: 'var(--text-primary)',
        fontSize: 11,
        fontWeight: 500,
      },
      labelBgStyle: {
        fill: 'var(--surface-2)',
        fillOpacity: 1,
        stroke: 'var(--border)',
        strokeWidth: 1,
      },
      labelBgPadding: [10, 5],
      labelBgBorderRadius: 6,
    }))

    return { flowNodes: builtNodes, flowEdges: builtEdges }
  }, [nodes, edges])

  if (edges.length === 0) {
    return (
      <EmptyState
        icon={GitBranch}
        title="No correlated findings in this scan"
        description="Findings in this scan did not match any multi-step attack-chain rules."
      />
    )
  }

  return (
    <div className="space-y-3">
      <p className="text-xs text-muted-foreground">
        Showing {nodes.length} correlated finding(s) linked across {edges.length} attack-chain
        step(s). Click any finding card to open its detail view.
      </p>
      <div className="h-[420px] w-full overflow-hidden rounded-xl border border-border bg-card">
        <ReactFlow
          nodes={flowNodes}
          edges={flowEdges}
          nodeTypes={NODE_TYPES}
          fitView
          fitViewOptions={{ padding: 0.25, maxZoom: 1.05 }}
          proOptions={{ hideAttribution: true }}
          onNodeClick={(_event, node) => {
            void navigate(`/findings/${node.data.finding_id}`)
          }}
        >
          <Background gap={20} size={1} color="var(--border)" />
          <Controls />
        </ReactFlow>
      </div>
    </div>
  )
}
