import { useOutletContext } from 'react-router-dom';
import type { Campaign, Project } from '../api/types';

export interface ProjectContext {
  project: Project;
  setProject: (project: Project) => void;
}

export interface CampaignContext {
  campaign: Campaign;
  setCampaign: (campaign: Campaign) => void;
  reload: () => Promise<void>;
}

export const useProjectContext = () => useOutletContext<ProjectContext>();
export const useCampaignContext = () => useOutletContext<CampaignContext>();
