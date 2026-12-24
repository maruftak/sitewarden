/** The list of downloads, as the dashboard and connectors/manifest.json have it. */
export interface Download {
  file: string;
  version: string;
  bytes: number;
  sha256: string;
}

/** What the dashboard shows next to each download button. */
export interface Manifest {
  wordpress: Download;
  worker: Download;
  node: Download;
  agent: Download;
}
