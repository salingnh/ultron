import React, { lazy, Suspense } from 'react';
import { Routes, Route, Navigate } from 'react-router-dom';
import { Layout } from './components/Layout';
import { CampaignListScreen } from './screens/CampaignListScreen';
import { ProjectCreateScreen } from './screens/ProjectCreateScreen';
import { CampaignDetailScreen } from './screens/CampaignDetailScreen';
import { ProjectListScreen } from './screens/ProjectListScreen';
import { ProjectDetailScreen } from './screens/ProjectDetailScreen';
import { ProjectDiffScreen } from './screens/ProjectDiffScreen';
import { JobTableFlowScreen } from './screens/JobTableFlowScreen';
import { AssetGraphScreen } from './screens/AssetGraphScreen';
import { ToolCatalogueScreen } from './screens/ToolCatalogueScreen';
import { ActivityScreen } from './screens/ActivityScreen';
import { FindingsScreen } from './screens/FindingsScreen';

const GraphExplorer = lazy(() => import('./screens/GraphExplorer'));

export const App: React.FC = () => {
  return (
    <Routes>
      <Route path="/" element={<Layout />}>
        <Route index element={<Navigate to="/campaigns" replace />} />
        <Route path="projects" element={<ProjectListScreen />} />
        <Route path="projects/new" element={<ProjectCreateScreen />} />
        <Route path="projects/:id" element={<ProjectDetailScreen />} />
        <Route path="projects/:id/diff" element={<ProjectDiffScreen />} />
        <Route path="campaigns" element={<CampaignListScreen />} />
        <Route path="campaigns/:id" element={<CampaignDetailScreen />} />
        <Route path="jobs" element={<JobTableFlowScreen />} />
        <Route path="activity" element={<ActivityScreen />} />
        <Route path="graph" element={<Suspense fallback={<p role="status">Đang mở đồ thị…</p>}><GraphExplorer /></Suspense>} />
        <Route path="assets" element={<AssetGraphScreen />} />
        <Route path="findings" element={<FindingsScreen />} />
        <Route path="findings/:findingId" element={<FindingsScreen />} />
        <Route path="tools" element={<ToolCatalogueScreen />} />
        <Route path="*" element={<Navigate to="/campaigns" replace />} />
      </Route>
    </Routes>
  );
};
