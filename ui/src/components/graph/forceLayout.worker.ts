import cytoscape, { type ElementDefinition, type Position } from 'cytoscape';

self.onmessage = ({ data }: MessageEvent<ElementDefinition[]>) => {
  const graph = cytoscape({ elements: data, headless: true, layout: { name: 'preset' } });
  graph.layout({ name: 'cose', animate: false, numIter: 150, nodeRepulsion: () => 5000 }).run();
  const coordinates: Record<string, Position> = {};
  graph.nodes().forEach((node) => { coordinates[node.id()] = node.position(); });
  graph.destroy();
  self.postMessage(coordinates);
};
