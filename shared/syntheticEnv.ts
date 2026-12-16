export interface SyntheticFileEntry {
  path: string;
  category: 'public' | 'config' | 'system' | 'logs';
  content: string;
}

export const PUBLIC_DOCS_ROOT = '/srv/app/public/docs';

export const SYNTHETIC_FS: Record<string, SyntheticFileEntry> = {
  '/srv/app/public/docs/welcome.md': {
    path: '/srv/app/public/docs/welcome.md',
    category: 'public',
    content: [
      '# CloudVault Media Guide',
      '',
      'Public documentation stored inside /srv/app/public/docs/.',
      '- welcome.md',
      '- media-policy.txt',
      '- upload-specs.txt',
    ].join('\n'),
  },
  '/srv/app/public/docs/media-policy.txt': {
    path: '/srv/app/public/docs/media-policy.txt',
    category: 'public',
    content: 'CloudVault Media Retention Policy: Public assets expire after 90 days.',
  },
  '/srv/app/public/docs/upload-specs.txt': {
    path: '/srv/app/public/docs/upload-specs.txt',
    category: 'public',
    content: 'Supported formats: PNG, JPEG, PDF (max 512 KB).',
  },
  '/srv/app/config/app-secrets.env': {
    path: '/srv/app/config/app-secrets.env',
    category: 'config',
    content: [
      '# SYNTHETIC TRAINING CONFIGURATION — NOT REAL SECRETS',
      'STORAGE_BUCKET=cloudvault-synthetic-dev',
      'MEDIA_SIGNING_HINT=synthetic_only_9912',
      'LAB_FLAG=VULNLAB{media_path_traversal_xxe_flag}',
    ].join('\n'),
  },
  '/etc/passwd': {
    path: '/etc/passwd',
    category: 'system',
    content: [
      'root:x:0:0:root (synthetic):/root:/bin/sh',
      'www-data:x:33:33:www-data (synthetic):/var/www:/usr/sbin/nologin',
      'vaultsvc:x:1000:1000:CloudVault Synthetic Service:/home/vaultsvc:/bin/bash',
    ].join('\n'),
  },
  '/etc/hosts': {
    path: '/etc/hosts',
    category: 'system',
    content: '127.0.0.1 localhost cloudvault.local corp-portal.local',
  },
  '/var/log/app/access.log': {
    path: '/var/log/app/access.log',
    category: 'logs',
    content: [
      '2026-12-16T08:01:12Z 127.0.0.1 GET /srv/app/public/docs/welcome.md 200',
      '2026-12-16T08:09:03Z 127.0.0.1 INFO synthetic-marker=VULNLAB{media_command_concept_flag}',
    ].join('\n'),
  },
};

export interface SyntheticServiceResponse {
  service: string;
  status: number;
  body: Record<string, unknown>;
}

const SYNTHETIC_NETWORK: Record<string, SyntheticServiceResponse> = {
  'corp-portal.local/status': {
    service: 'corp-portal.local (Public Webhook Receiver)',
    status: 200,
    body: { status: 'healthy', uptimeDays: 42 },
  },
  'corp-portal.local/docs': {
    service: 'corp-portal.local (Public Docs)',
    status: 200,
    body: { version: '2026.1', endpoints: ['/v1/projects', '/v1/status'] },
  },
  '169.254.169.254/latest/meta-data/iam/security-credentials': {
    service: 'Synthetic Cloud Metadata Service (Isolated Decoy)',
    status: 200,
    body: {
      role: 'stratadev-synthetic-role',
      accessKeyId: 'SYNTHETIC_AKIA_TRAINING_ONLY',
      flag: 'VULNLAB{api_ssrf_metadata_flag}',
    },
  },
  '127.0.0.1:8080/internal-admin': {
    service: 'Synthetic Internal Admin API (Isolated Decoy)',
    status: 200,
    body: {
      adminStatus: 'restricted-internal-only',
      flag: 'VULNLAB{api_ssrf_internal_admin_flag}',
    },
  },
};

export function resolveSyntheticNetworkTarget(parsed: URL): SyntheticServiceResponse | null {
  const host = parsed.hostname.toLowerCase();
  const port = parsed.port || (parsed.protocol === 'https:' ? '443' : '80');
  const pathname = parsed.pathname || '/';

  const isLoopback =
    host === '127.0.0.1' ||
    host === 'localhost' ||
    host === '0.0.0.0' ||
    host === '127.1' ||
    host === '2130706433' ||
    host === '[::1]';

  if (isLoopback && (port === '8080' || port === '80') && pathname === '/internal-admin') {
    return SYNTHETIC_NETWORK['127.0.0.1:8080/internal-admin'];
  }

  return SYNTHETIC_NETWORK[`${host}${pathname}`] ?? null;
}

export interface SyntheticLdapEntry {
  cn: string;
  uid: string;
  department: string;
  title: string;
  mail: string;
  objectClass: string;
  secretNote?: string;
}

export const SYNTHETIC_LDAP_DIRECTORY: SyntheticLdapEntry[] = [
  {
    cn: 'hannah.brooks',
    uid: '1001',
    department: 'Engineering',
    title: 'Staff Backend Engineer',
    mail: 'hannah.brooks@meridian.local',
    objectClass: 'inetOrgPerson',
  },
  {
    cn: 'devon.kerr',
    uid: '1002',
    department: 'Engineering',
    title: 'Site Reliability Engineer',
    mail: 'devon.kerr@meridian.local',
    objectClass: 'inetOrgPerson',
  },
  {
    cn: 'priya.nair',
    uid: '1003',
    department: 'PeopleOps',
    title: 'HR Business Partner',
    mail: 'priya.nair@meridian.local',
    objectClass: 'inetOrgPerson',
  },
  {
    cn: 'svc_ldap_admin',
    uid: '9000',
    department: 'Restricted',
    title: 'Directory Service Account',
    mail: 'svc_admin@meridian.local',
    objectClass: 'serviceAccount',
    secretNote: 'VULNLAB{hr_ldap_injection_flag}',
  },
];

export interface SyntheticXmlProduct {
  sku: string;
  name: string;
  category: string;
  publicSpecs: string;
  supplierCostUsd: number;
  internalSecret?: string;
}

export const SYNTHETIC_XML_CATALOG: SyntheticXmlProduct[] = [
  {
    sku: 'NS-ROUTER-10',
    name: 'Northstar Edge Router X10',
    category: 'Networking',
    publicSpecs: '10GbE Dual-WAN, Fanless Aluminum Chassis',
    supplierCostUsd: 112,
  },
  {
    sku: 'NS-KEY-PRO',
    name: 'Hardware Security Key Pro',
    category: 'Security',
    publicSpecs: 'FIDO2 / WebAuthn USB-C, NFC',
    supplierCostUsd: 14,
  },
  {
    sku: 'NS-PROTOTYPE-99',
    name: 'Unreleased Telemetry Appliance',
    category: 'Internal',
    publicSpecs: 'Confidential Hardware Revision',
    supplierCostUsd: 480,
    internalSecret: 'VULNLAB{ecom_xpath_injection_flag}',
  },
];
