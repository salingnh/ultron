import { useEffect, useRef, useState } from 'react';
import { apiClient, toUiError } from '../../api/client';
import type { UiError } from '../../api/types';
import type { GraphView } from './graphModel';

type Expansion = { index: number; pages: GraphView[] };

export function useGraphExpansion(scopeKey: string, destination: string, viewKey: string) {
  const [pages, setPages] = useState<Record<string, Expansion>>({});
  const [paths, setPaths] = useState<Awaited<ReturnType<typeof apiClient.getGraphPaths>>>();
  const [anchor, setAnchor] = useState('');
  const [error, setError] = useState<UiError>();
  const [pendingNode, setPendingNode] = useState('');
  const [pendingPath, setPendingPath] = useState(false);
  const expansionRequest = useRef<AbortController>();

  useEffect(() => {
    setPages({});
    setAnchor('');
    setError(undefined);
    setPendingNode('');
    return () => expansionRequest.current?.abort();
  }, [viewKey]);

  useEffect(() => {
    setPaths(undefined);
    setPendingPath(Boolean(destination && scopeKey));
    if (!destination || !scopeKey) return;
    const controller = new AbortController();
    const params = new URLSearchParams(scopeKey);
    params.delete('edge_types');
    params.set('to', destination);
    apiClient.getGraphPaths(params, controller.signal).then(
      (response) => { if (!controller.signal.aborted) setPaths(response); },
      (err) => { if (!controller.signal.aborted) setError(toUiError(err, '/graph/paths')); },
    ).finally(() => { if (!controller.signal.aborted) setPendingPath(false); });
    return () => controller.abort();
  }, [destination, scopeKey]);

  const expand = async (id: string, step: 'toggle' | 'next' | 'prev' = 'toggle') => {
    const current = pages[id];
    setAnchor(id);
    setError(undefined);
    if (step === 'toggle' && current) {
      setPages((state) => {
        const next = { ...state };
        delete next[id];
        return next;
      });
      return;
    }
    const index = current ? current.index + (step === 'prev' ? -1 : 1) : 0;
    if (index < 0) return;
    if (current?.pages[index]) {
      setPages((state) => ({ ...state, [id]: { ...current, index } }));
      return;
    }
    const cursor = current?.pages[current.index].next_cursor;
    if (current && !cursor) return;
    expansionRequest.current?.abort();
    const controller = new AbortController();
    expansionRequest.current = controller;
    setPendingNode(id);
    const params = new URLSearchParams(scopeKey);
    params.set('limit', '20');
    if (cursor) params.set('cursor', cursor);
    try {
      const page = await apiClient.getGraphNeighbors(id, params, controller.signal);
      if (controller.signal.aborted) return;
      if (page.truncation_reasons.includes('timeout') && current) {
        setError({ code: 'GRAPH_TIMEOUT', message: 'Truy vấn hết thời gian. Trang hiện tại vẫn đang hiển thị.' });
        return;
      }
      setPages((state) => ({ ...state, [id]: { index, pages: [...(current?.pages ?? []), page] } }));
    } catch (err) {
      if (!controller.signal.aborted) setError(toUiError(err));
    } finally {
      if (!controller.signal.aborted) setPendingNode('');
    }
  };

  return { pages, paths, anchor, error, expand, pendingNode, pendingPath };
}
