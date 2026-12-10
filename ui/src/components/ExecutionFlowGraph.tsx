import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ReactFlow,
  Background,
  Controls,
  MiniMap,
  Handle,
  Position,
  useNodesState,
  useReactFlow,
  ReactFlowProvider,
  type Node,
  type Edge,
  type NodeProps,
  type NodeTypes,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { Clock, Maximize2, ShieldAlert, X } from 'lucide-react';
import { StatusChip } from './StatusChip';
import { CopyableId } from './CopyableId';
import { JobLimitsAndCoverage } from './JobLimitsAndCoverage';
import {
  formatServedLine,
  formatDurationShort,
  type ExecutionFlowItem,
  type ExecutionFlowModel,
  type FlowStepCard,
  type SeverityGroupCard,
} from '../utils/executionFlow';
import {
  formatNewAssetsLine,
  formatResultSummaryLine,
  getResultSummaryBadges,
} from '../utils/resultSummary';

const WAIT_REASON_LABELS: Record<string, string> = {
  DEPENDENCY_PENDING: 'Chờ job tiền nhiệm (Pending)',
  DEPENDENCY_FAILED: 'Job tiền nhiệm thất bại (Failed)',
  CAMPAIGN_PAUSED: 'Chiến dịch đang tạm dừng',
  BUDGET_EXHAUSTED: 'Hết hạn mức ngân sách',
  CONCURRENCY_LIMIT: 'Đạt trần job đồng thời',
  RATE_LIMITED: 'Giới hạn tốc độ yêu cầu',
  PROVIDER_UNAVAILABLE: 'Công cụ chưa sẵn sàng',
  MANUAL_HOLD: 'Giữ thủ công bởi vận hành',
};

interface StepNodeData extends Record<string, unknown> {
  item: FlowStepCard;
  vertical: boolean;
}

interface SeverityNodeData extends Record<string, unknown> {
  item: SeverityGroupCard;
  vertical: boolean;
}

function statusBorderColor(status: string): string {
  if (status === 'FAILED') return 'var(--danger)';
  if (status === 'RUNNING') return 'var(--accent)';
  if (status === 'SUCCEEDED') return 'var(--success)';
  if (status === 'CANCELLED') return 'var(--warning)';
  return 'var(--line)';
}

const StepCardNode: React.FC<NodeProps<Node<StepNodeData>>> = ({ data }) => {
  const { item, vertical } = data;
  const isJob = item.kind === 'job' && item.job;
  const borderColor = isJob ? statusBorderColor(item.status) : 'var(--line)';
  const showAttempt = isJob && (item.job!.attempt > 1 || item.job!.generation > 1);
  const resultLine = isJob ? formatResultSummaryLine(item.job!.result_summary) : null;
  const resultBadges = isJob
    ? getResultSummaryBadges(item.job!.result_summary)
    : { coverageIncomplete: false, limitationsCount: 0, quarantinedCount: 0 };
  const decisionBadgeLabel =
    item.decision === 'stop' ? 'Dừng' : item.decision === 'wait' ? 'Chờ' : 'Quyết định';

  return (
    <div
      style={{
        padding: isJob ? '10px 12px' : '8px 12px',
        borderRadius: 'var(--radius-md)',
        backgroundColor: isJob ? 'var(--surface)' : 'var(--surface-2, var(--surface))',
        border: `2px solid ${borderColor}`,
        color: 'var(--ink)',
        fontSize: 'var(--text-xs)',
        width: '100%',
        boxSizing: 'border-box',
        boxShadow: 'var(--shadow-sm)',
        cursor: 'pointer',
      }}
    >
      <Handle
        type="target"
        position={vertical ? Position.Top : Position.Left}
        style={{ background: 'var(--line)', width: 6, height: 6 }}
      />

      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          gap: 6,
          marginBottom: 6,
          flexWrap: 'wrap',
        }}
      >
        <span
          className="brand-badge"
          style={{ fontWeight: 700, backgroundColor: 'var(--accent-bg)', color: 'var(--accent)' }}
        >
          Bước {item.stepNumber}
        </span>
        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          {item.durationText && (
            <span className="mono tabular" style={{ fontSize: '11px', color: 'var(--muted)' }}>
              {item.durationText}
            </span>
          )}
          {isJob ? (
            <StatusChip status={item.status} size="sm" kind="job" />
          ) : (
            <span
              className="status-chip"
              style={{
                fontSize: '11px',
                padding: '1px 7px',
                backgroundColor: 'var(--subtle)',
                color: 'var(--muted)',
                border: '1px solid var(--line)',
              }}
            >
              {decisionBadgeLabel}
            </span>
          )}
        </div>
      </div>

      <div
        style={{
          fontWeight: 600,
          fontSize: isJob ? 'var(--text-sm)' : 'var(--text-xs)',
          color: 'var(--ink)',
          lineHeight: 1.35,
          wordBreak: 'break-word',
        }}
      >
        {item.title}
      </div>

      {isJob && item.targetsSummary && (
        <div
          className="mono"
          style={{
            fontSize: '11px',
            color: 'var(--muted)',
            marginTop: 4,
            overflow: 'hidden',
            textOverflow: 'ellipsis',
            whiteSpace: 'nowrap',
          }}
          title={item.targetsSummary}
        >
          {item.targetsSummary}
        </div>
      )}

      {resultLine && (
        <div
          style={{
            fontSize: '11.5px',
            color: 'var(--ink)',
            marginTop: 5,
            lineHeight: 1.35,
            wordBreak: 'break-word',
          }}
        >
          {resultLine}
        </div>
      )}

      {(resultBadges.coverageIncomplete || resultBadges.quarantinedCount > 0) && (
        <div style={{ display: 'flex', gap: 4, marginTop: 5, flexWrap: 'wrap' }}>
          {resultBadges.coverageIncomplete && (
            <span className="status-chip warning" style={{ fontSize: '10.5px', padding: '1px 6px' }}>
              Phủ sóng chưa đầy đủ
            </span>
          )}
          {resultBadges.quarantinedCount > 0 && (
            <span className="status-chip warning" style={{ fontSize: '10.5px', padding: '1px 6px' }}>
              {resultBadges.quarantinedCount} mục bị cách ly
            </span>
          )}
        </div>
      )}

      {showAttempt && (
        <div style={{ display: 'flex', gap: 4, marginTop: 6, flexWrap: 'wrap' }}>
          {item.job!.attempt > 1 && (
            <span className="brand-badge">Lần thử #{item.job!.attempt}</span>
          )}
          {item.job!.generation > 1 && (
            <span className="brand-badge">Thế hệ G{item.job!.generation}</span>
          )}
        </div>
      )}

      {isJob && item.job!.status === 'QUEUED' && item.job!.wait_reason && (
        <div
          style={{
            marginTop: 6,
            padding: '4px 6px',
            backgroundColor: 'var(--warning-bg)',
            color: 'var(--warning)',
            borderRadius: 'var(--radius-sm)',
            border: '1px solid var(--warning)',
            fontSize: '11px',
            display: 'flex',
            alignItems: 'center',
            gap: 4,
          }}
        >
          <Clock size={11} />
          <span>{WAIT_REASON_LABELS[item.job!.wait_reason.code] || item.job!.wait_reason.code}</span>
        </div>
      )}

      <Handle
        type="source"
        position={vertical ? Position.Bottom : Position.Right}
        style={{ background: 'var(--line)', width: 6, height: 6 }}
      />
    </div>
  );
};

const SeverityGroupNode: React.FC<NodeProps<Node<SeverityNodeData>>> = ({ data }) => {
  const { item, vertical } = data;
  const modelLabel = formatServedLine(item.models, item.served) || 'n/a';
  const findingsPart =
    item.findingsCount !== null ? `${item.findingsCount} finding` : `${item.sessionCount} phiên`;
  const costPart = `$${item.totalCostUsd.toFixed(4)}`;

  return (
    <div
      style={{
        padding: '10px 12px',
        borderRadius: 'var(--radius-md)',
        backgroundColor: 'var(--surface)',
        border: '2px solid var(--accent)',
        color: 'var(--ink)',
        fontSize: 'var(--text-xs)',
        width: '100%',
        boxSizing: 'border-box',
        boxShadow: 'var(--shadow-sm)',
        cursor: 'pointer',
      }}
    >
      <Handle
        type="target"
        position={vertical ? Position.Top : Position.Left}
        style={{ background: 'var(--line)', width: 6, height: 6 }}
      />
      <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginBottom: 6 }}>
        <ShieldAlert size={13} style={{ color: 'var(--accent)', flexShrink: 0 }} />
        <span style={{ fontWeight: 700, color: 'var(--ink)' }}>Đánh giá sau quét</span>
        <span className="brand-badge">{item.sessionCount} phiên</span>
      </div>
      <div style={{ fontSize: '11px', color: 'var(--muted)', lineHeight: 1.4, wordBreak: 'break-word' }}>
        Chấm mức nghiêm trọng · {findingsPart} · {modelLabel} · {costPart}
      </div>
    </div>
  );
};

const NODE_TYPES: NodeTypes = {
  stepCard: StepCardNode,
  severityGroup: SeverityGroupNode,
};

const InnerFlowCanvas: React.FC<{
  model: ExecutionFlowModel;
  onSelectItem: (item: ExecutionFlowItem) => void;
}> = ({ model, onSelectItem }) => {
  const { fitView } = useReactFlow();
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [containerWidth, setContainerWidth] = useState<number>(1200);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    if (el.clientWidth > 0) setContainerWidth(el.clientWidth);
    if (typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver((entries) => {
      const w = entries[0]?.contentRect?.width;
      if (w && w > 0) setContainerWidth(w);
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  const isNarrow = containerWidth < 720;

  const { nodes, edges, itemById, canvasHeight } = useMemo(() => {
    const items: ExecutionFlowItem[] = [...model.steps];
    if (model.severityGroup) items.push(model.severityGroup);

    const map = new Map<string, ExecutionFlowItem>();
    for (const it of items) map.set(it.id, it);

    const jobNodeIdByJobId = new Map<string, string>();
    for (const st of model.steps) {
      if (st.job) jobNodeIdByJobId.set(st.job.job_id, st.id);
    }

    const cardWidth = isNarrow ? Math.min(310, Math.max(240, containerWidth - 36)) : 240;
    const cols = isNarrow ? 1 : items.length > 6 ? 4 : Math.min(4, Math.max(1, items.length));
    const gapX = isNarrow ? 0 : 36;
    const gapY = isNarrow ? 34 : 52;
    const cardHeightEst = 138;

    const rfNodes: Node[] = items.map((item, idx) => {
      const col = isNarrow ? 0 : idx % cols;
      const row = isNarrow ? idx : Math.floor(idx / cols);
      const rowCount = isNarrow ? 1 : Math.min(cols, items.length - row * cols);
      const rowWidth = rowCount * cardWidth + (rowCount - 1) * gapX;
      const startX = isNarrow ? 16 : Math.max(16, Math.round((containerWidth - rowWidth) / 2));
      const x = startX + col * (cardWidth + gapX);
      const y = 16 + row * (cardHeightEst + gapY);

      return {
        id: item.id,
        type: item.kind === 'severity_group' ? 'severityGroup' : 'stepCard',
        position: { x, y },
        width: cardWidth,
        initialWidth: cardWidth,
        initialHeight: cardHeightEst,
        style: { width: cardWidth },
        data: { item, vertical: isNarrow },
      };
    });

    const rfEdges: Edge[] = [];
    const seenEdgePairs = new Set<string>();

    // Real depends_on edges between jobs
    for (const dep of model.dependsOnEdges) {
      const src = jobNodeIdByJobId.get(dep.fromJobId);
      const dst = jobNodeIdByJobId.get(dep.toJobId);
      if (src && dst && src !== dst) {
        seenEdgePairs.add(`${src}->${dst}`);
        rfEdges.push({
          id: `dep-${src}-${dst}`,
          source: src,
          target: dst,
          type: 'smoothstep',
          animated: true,
          style: { stroke: 'var(--accent)', strokeWidth: 2 },
        });
      }
    }

    // Subtle step progression connectors (no labels)
    for (let i = 0; i < items.length - 1; i++) {
      const src = items[i].id;
      const dst = items[i + 1].id;
      if (!seenEdgePairs.has(`${src}->${dst}`)) {
        rfEdges.push({
          id: `seq-${src}-${dst}`,
          source: src,
          target: dst,
          type: 'smoothstep',
          style: { stroke: 'var(--line)', strokeWidth: 1.5, strokeDasharray: '4 3' },
        });
      }
    }

    const rows = isNarrow ? items.length : Math.max(1, Math.ceil(items.length / cols));
    const computedHeight = isNarrow
      ? Math.min(820, Math.max(420, rows * (cardHeightEst + gapY) + 40))
      : Math.min(680, Math.max(420, rows * (cardHeightEst + gapY) + 120));

    return { nodes: rfNodes, edges: rfEdges, itemById: map, canvasHeight: computedHeight };
  }, [model, isNarrow, containerWidth]);

  const [rfNodes, setRfNodes, onNodesChange] = useNodesState(nodes);
  useEffect(() => {
    setRfNodes(nodes);
  }, [nodes, setRfNodes]);

  const handleFit = useCallback(() => {
    fitView({ padding: 0.12, maxZoom: 1.0, minZoom: 0.25 });
  }, [fitView]);

  useEffect(() => {
    if (rfNodes.length === 0) return;
    const raf = requestAnimationFrame(() => {
      fitView({ padding: 0.12, maxZoom: 1.0, minZoom: 0.25 });
    });
    return () => cancelAnimationFrame(raf);
  }, [rfNodes.length, isNarrow, fitView]);

  return (
    <div
      ref={containerRef}
      className="flow-container"
      style={{
        height: canvasHeight,
        width: '100%',
        maxWidth: '100%',
        position: 'relative',
        overflow: 'hidden',
      }}
      aria-label="Luồng thực thi theo bước React Flow"
    >
      <div style={{ position: 'absolute', top: 12, right: 12, zIndex: 5 }}>
        <button
          type="button"
          className="btn btn-sm"
          style={{ backgroundColor: 'var(--surface)', border: '1px solid var(--line)', boxShadow: 'var(--shadow-sm)' }}
          onClick={handleFit}
          title="Thu phóng vừa vặn khung hình (Fit View)"
        >
          <Maximize2 size={13} /> Vừa khung
        </button>
      </div>

      <ReactFlow
        nodes={rfNodes}
        edges={edges}
        onNodesChange={onNodesChange}
        nodeTypes={NODE_TYPES}
        fitView
        fitViewOptions={{ padding: 0.12, maxZoom: 1.0, minZoom: 0.25 }}
        minZoom={0.25}
        maxZoom={1.5}
        style={{ width: '100%', height: '100%', overflow: 'clip' }}
        onNodeClick={(_event, node) => {
          const matched = itemById.get(node.id);
          if (matched) onSelectItem(matched);
        }}
      >
        <Background color="var(--line)" gap={16} />
        <Controls />
        {!isNarrow && (
          <MiniMap
            className="flow-minimap"
            pannable
            zoomable
            bgColor="var(--surface)"
            nodeColor={(node) => {
              const step = (node.data as unknown as StepNodeData | undefined)?.item;
              if (!step) return '#3b82f6';
              if (step.status === 'FAILED') return '#ef4444';
              if (step.status === 'RUNNING') return '#3b82f6';
              if (step.status === 'SUCCEEDED') return '#22c55e';
              if (step.status === 'CANCELLED') return '#f59e0b';
              return '#64748b';
            }}
            nodeStrokeColor="var(--line)"
            nodeStrokeWidth={1}
            nodeBorderRadius={4}
            maskColor="var(--minimap-mask, rgba(18, 32, 43, 0.14))"
            style={{
              background: 'var(--surface)',
              border: '1px solid var(--line)',
              borderRadius: 'var(--radius-md)',
              width: 150,
              height: 92,
            }}
          />
        )}
      </ReactFlow>
    </div>
  );
};

export const ExecutionFlowGraph: React.FC<{ model: ExecutionFlowModel }> = ({ model }) => {
  const [selectedItem, setSelectedItem] = useState<ExecutionFlowItem | null>(null);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <ReactFlowProvider>
        <InnerFlowCanvas model={model} onSelectItem={setSelectedItem} />
      </ReactFlowProvider>

      {selectedItem && (
        <aside
          role="dialog"
          aria-label="Chi tiết kỹ thuật bước thực thi"
          style={{
            position: 'fixed',
            top: 0,
            right: 0,
            bottom: 0,
            width: 'min(440px, 100vw)',
            backgroundColor: 'var(--surface)',
            borderLeft: '1px solid var(--line)',
            boxShadow: 'var(--shadow-lg)',
            zIndex: 1100,
            padding: 20,
            overflowY: 'auto',
            display: 'flex',
            flexDirection: 'column',
            gap: 12,
          }}
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
            <h3 style={{ fontSize: 'var(--text-base)', fontWeight: 700, margin: 0 }}>
              {selectedItem.kind === 'severity_group'
                ? 'Chi tiết chấm mức nghiêm trọng'
                : `Bước ${selectedItem.stepNumber}: ${selectedItem.title}`}
            </h3>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setSelectedItem(null)}
              aria-label="Đóng chi tiết bước"
            >
              <X size={14} /> Đóng
            </button>
          </div>

          {selectedItem.kind === 'severity_group' ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10, fontSize: 'var(--text-xs)' }}>
              <div>
                <span style={{ color: 'var(--muted)' }}>Số phiên đánh giá:</span>{' '}
                <strong>{selectedItem.sessionCount}</strong>
                {selectedItem.findingsCount !== null && (
                  <span> · <strong>{selectedItem.findingsCount}</strong> finding</span>
                )}
              </div>
              <div>
                <span style={{ color: 'var(--muted)' }}>Model / Endpoint:</span>{' '}
                <span className="mono">{formatServedLine(selectedItem.models, selectedItem.served) || 'n/a'}</span>
              </div>
              <div>
                <span style={{ color: 'var(--muted)' }}>Tổng token / chi phí:</span>{' '}
                <strong className="tabular">{selectedItem.totalTokens.toLocaleString('en-US')} tok</strong> ·{' '}
                <strong className="tabular">${selectedItem.totalCostUsd.toFixed(4)}</strong>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginTop: 4 }}>
                {selectedItem.sessions.map((s) => (
                  <div
                    key={s.sessionId}
                    style={{
                      padding: 10,
                      border: '1px solid var(--line)',
                      borderRadius: 'var(--radius-sm)',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 4,
                    }}
                  >
                    <CopyableId value={s.sessionId} prefix="Session" truncate={false} />
                    <div>
                      Trạng thái: <StatusChip status={s.status} size="sm" kind="job" />
                      {formatDurationShort(s.startedAt, s.finishedAt) && (
                        <span className="mono" style={{ marginLeft: 8, color: 'var(--muted)' }}>
                          {formatDurationShort(s.startedAt, s.finishedAt)}
                        </span>
                      )}
                    </div>
                    <div className="mono" style={{ color: 'var(--muted)' }}>
                      {formatServedLine(s.models, s.served) || 'n/a'}
                    </div>
                    <div className="tabular">
                      {(s.sentTokens || 0).toLocaleString('en-US')} tok · ${(s.sentCostUsd || 0).toFixed(4)}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8, fontSize: 'var(--text-xs)' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <StatusChip status={selectedItem.status} size="sm" kind={selectedItem.job ? 'job' : 'campaign'} />
                {selectedItem.durationText && (
                  <span className="mono" style={{ color: 'var(--muted)' }}>
                    Thời lượng: {selectedItem.durationText}
                  </span>
                )}
              </div>

              {selectedItem.sessionId && (
                <div>
                  <span style={{ color: 'var(--muted)' }}>Session ID:</span>
                  <CopyableId value={selectedItem.sessionId} truncate={false} />
                </div>
              )}

              {selectedItem.decision && (
                <div>
                  <span style={{ color: 'var(--muted)' }}>Quyết định phiên:</span>{' '}
                  <strong className="mono">{selectedItem.decision}</strong>
                  {selectedItem.stopReason && (
                    <span className="mono"> ({selectedItem.stopReason})</span>
                  )}
                </div>
              )}

              {(selectedItem.models?.length || selectedItem.served?.length) && (
                <div>
                  <span style={{ color: 'var(--muted)' }}>Model / Served:</span>{' '}
                  <span className="mono">{formatServedLine(selectedItem.models, selectedItem.served)}</span>
                </div>
              )}

              {(selectedItem.sentTokens !== undefined || selectedItem.sentCostUsd !== undefined) && (
                <div className="tabular">
                  <span style={{ color: 'var(--muted)' }}>Ngân sách phiên:</span>{' '}
                  <strong>{(selectedItem.sentTokens || 0).toLocaleString('en-US')} tok</strong> ·{' '}
                  <strong>${(selectedItem.sentCostUsd || 0).toFixed(4)}</strong>
                </div>
              )}

              {selectedItem.job && (
                <>
                  <hr style={{ border: 0, borderTop: '1px solid var(--line)', margin: '4px 0' }} />
                  <div>
                    <span style={{ color: 'var(--muted)' }}>Job ID:</span>
                    <CopyableId value={selectedItem.job.job_id} truncate={false} />
                  </div>
                  <div>
                    <span style={{ color: 'var(--muted)' }}>Capability / Tool:</span>{' '}
                    <strong className="mono">{selectedItem.job.capability}</strong> ·{' '}
                    <strong>{selectedItem.job.provider}</strong> ({selectedItem.job.provider_version || 'n/a'})
                  </div>
                  <div>
                    <span style={{ color: 'var(--muted)' }}>Attempt / Generation:</span>{' '}
                    <span className="mono">#{selectedItem.job.attempt} / G{selectedItem.job.generation}</span>
                  </div>
                  {selectedItem.targetsSummary && (
                    <div>
                      <span style={{ color: 'var(--muted)' }}>Mục tiêu:</span>{' '}
                      <span className="mono">{selectedItem.targetsSummary}</span>
                    </div>
                  )}
                  {selectedItem.job.result_summary && (() => {
                    const summary = selectedItem.job.result_summary;
                    const line = formatResultSummaryLine(summary);
                    const newAssets = formatNewAssetsLine(summary);
                    const badges = getResultSummaryBadges(summary);
                    return (
                      <div
                        style={{
                          padding: 8,
                          backgroundColor: 'var(--subtle)',
                          border: '1px solid var(--line)',
                          borderRadius: 'var(--radius-sm)',
                          display: 'flex',
                          flexDirection: 'column',
                          gap: 4,
                        }}
                      >
                        <div style={{ fontWeight: 600, color: 'var(--ink)' }}>Kết quả job</div>
                        {line && <div>{line}</div>}
                        {newAssets && (
                          <div style={{ color: 'var(--muted)' }}>
                            Tài sản mới: <span style={{ color: 'var(--ink)' }}>{newAssets}</span>
                          </div>
                        )}
                        {(badges.coverageIncomplete || badges.quarantinedCount > 0) && (
                          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 2 }}>
                            {badges.coverageIncomplete && (
                              <span className="status-chip warning" style={{ fontSize: '11px' }}>
                                Phủ sóng chưa đầy đủ · {badges.limitationsCount} giới hạn (coverage_incomplete)
                              </span>
                            )}
                            {badges.quarantinedCount > 0 && (
                              <span className="status-chip warning" style={{ fontSize: '11px' }}>
                                {badges.quarantinedCount} mục bị cách ly
                              </span>
                            )}
                          </div>
                        )}
                      </div>
                    );
                  })()}
                  {selectedItem.job.wait_reason && (
                    <div
                      style={{
                        padding: 8,
                        backgroundColor: 'var(--warning-bg)',
                        border: '1px solid var(--warning)',
                        borderRadius: 'var(--radius-sm)',
                      }}
                    >
                      <div style={{ fontWeight: 600, color: 'var(--warning)' }}>
                        Wait reason: {WAIT_REASON_LABELS[selectedItem.job.wait_reason.code] || selectedItem.job.wait_reason.code}
                      </div>
                      {selectedItem.job.wait_reason.detail && (
                        <div style={{ marginTop: 4 }}>{selectedItem.job.wait_reason.detail}</div>
                      )}
                    </div>
                  )}
                  <JobLimitsAndCoverage job={selectedItem.job} />
                </>
              )}
            </div>
          )}
        </aside>
      )}
    </div>
  );
};
