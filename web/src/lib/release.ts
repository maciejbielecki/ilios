// Where the installation files of a server version are published, and what they are called
// (docs/install/INSTALL.md §2, .github/workflows/release.yml). The version is the server's, never a placeholder.

import { useApiQuery } from '../api/hooks';

export interface ReleaseFiles {
  version: string;
  /** The page of the release, for people who want to look at it first. Null when the build names no repository. */
  page: string | null;
  msi: string;
  deb: string;
  rpm: string;
  windowsZip: string;
  linuxTar: string;
  /** Folder inside the archives. */
  windowsDir: string;
  linuxDir: string;
  /** Address of one of the files, or null when the build names no repository. */
  url: (file: string) => string | null;
}

export function releaseFiles(version: string, repository: string = __ILIOS_SOURCE_URL__): ReleaseFiles {
  const repo = repository.replace(/\/+$/, '');
  const windowsDir = `ilios-${version}-windows-x86_64`;
  const linuxDir = `ilios-${version}-linux-x86_64`;
  return {
    version,
    page: repo ? `${repo}/releases/tag/v${version}` : null,
    msi: `ilios-agent-${version}-x64.msi`,
    deb: `ilios-agent_${version}-1_amd64.deb`,
    rpm: `ilios-agent-${version}-1.x86_64.rpm`,
    windowsZip: `${windowsDir}.zip`,
    linuxTar: `${linuxDir}.tar.gz`,
    windowsDir,
    linuxDir,
    url: (file) => (repo ? `${repo}/releases/download/v${version}/${file}` : null),
  };
}

/** The files of the running server's version (`GET /health`); until it answers, those of this UI, which ships with it. */
export function useReleaseFiles(): ReleaseFiles {
  const q = useApiQuery<{ status: string; version: string }>('/health', undefined, { staleTime: 600_000 });
  return releaseFiles(q.data?.version || __ILIOS_VERSION__);
}
