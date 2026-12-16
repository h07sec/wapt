export type SecurityLevel = 'low' | 'medium' | 'high' | 'impossible';

export type TargetId =
  | 'banking'
  | 'social'
  | 'ecommerce'
  | 'media'
  | 'hr'
  | 'api';

export interface TargetAppInfo {
  id: TargetId;
  brandName: string;
  tagline: string;
  routePath: string;
  apiPrefix: string;
  description: string;
  defaultCredentials: string;
  owaspCoverage: string[];
  waptTopics: string[];
}

export interface TargetChallengeItem {
  id: string;
  targetId: TargetId;
  title: string;
  category: string;
  standardRef: string;
  objective: string;
  hints: string[];
  expectedFlag: string;
}
