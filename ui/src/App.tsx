import React, { lazy, Suspense } from 'react';
import { Routes, Route, Navigate } from 'react-router-dom';
import { Layout } from './components/Layout';
import { ProjectCreateScreen } from './screens/ProjectCreateScreen';
import { ProjectListScreen } from './screens/ProjectListScreen';
import { ProjectDiffScreen } from './screens/ProjectDiffScreen';
import { JobTableFlowScreen } from './screens/JobTableFlowScreen';
import { ToolCatalogueScreen } from './screens/ToolCatalogueScreen';
import { ActivityScreen } from './screens/ActivityScreen';
import { FindingsScreen } from './screens/FindingsScreen';
import { IntelStatusScreen } from './screens/IntelStatusScreen';
import { NotFoundScreen } from './screens/NotFoundScreen';
import { ProjectLayout } from './screens/project/ProjectLayout';
import { ProjectOverviewTab } from './screens/project/ProjectOverviewTab';
import { ProjectRunsTab } from './screens/project/ProjectRunsTab';
import { ProjectSettingsTab } from './screens/project/ProjectSettingsTab';
import { CampaignLayout } from './screens/campaign/CampaignLayout';
import { CampaignPolicyTab } from './screens/campaign/CampaignPolicyTab';
import { CampaignChatTab } from './screens/campaign/CampaignChatTab';

const GraphExplorer = lazy(() => import('./screens/GraphExplorer'));

const graph = (mode: 'graph' | 'tables') => (
  <Suspense fallback={<p role="status">Đang mở đồ thị…</p>}>
    <GraphExplorer key={mode} mode={mode} />
  </Suspense>
);

export const App: React.FC = () => {
  return (
    <Routes>
      <Route path="/" element={<Layout />}>
        <Route index element={<Navigate to="/projects" replace />} />
        <Route path="projects" element={<ProjectListScreen />} />
        <Route path="projects/new" element={<ProjectCreateScreen />} />
        <Route path="projects/:pid" element={<ProjectLayout />}>
          <Route path="overview" element={<ProjectOverviewTab />} />
          <Route path="campaigns" element={<ProjectRunsTab />} />
          <Route path="assets" element={graph('tables')} />
          <Route path="graph" element={graph('graph')} />
          <Route path="findings" element={<FindingsScreen key="project" scope="project" />} />
          <Route path="diff" element={<ProjectDiffScreen />} />
          <Route path="settings" element={<ProjectSettingsTab />} />
        </Route>
        <Route path="projects/:pid/campaigns/:cid" element={<CampaignLayout />}>
          <Route path="progress" element={<ActivityScreen />} />
          <Route path="flow" element={<JobTableFlowScreen key="flow" view="flow" />} />
          <Route path="jobs" element={<JobTableFlowScreen key="table" view="table" />} />
          <Route path="results" element={<FindingsScreen key="campaign" scope="campaign" />} />
          <Route path="chat" element={<CampaignChatTab />} />
          <Route path="policy" element={<CampaignPolicyTab />} />
        </Route>
        <Route path="triage" element={<FindingsScreen key="triage" scope="triage" />} />
        <Route path="tools" element={<ToolCatalogueScreen />} />
        <Route path="intel" element={<IntelStatusScreen />} />
        <Route path="*" element={<NotFoundScreen />} />
      </Route>
    </Routes>
  );
};
