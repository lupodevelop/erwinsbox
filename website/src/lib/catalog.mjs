export function validateCatalog(data) {
  if (data.schemaVersion !== 1 || !Array.isArray(data.releases) || !Array.isArray(data.reports)) throw new Error('Catalogo: formato non supportato');
  if (data.repository !== null && !/^[\w.-]+\/[\w.-]+$/.test(data.repository)) throw new Error('Repository non valido');
  const versions = new Set();
  for (const release of data.releases) {
    if (!/^v?\d+\.\d+\.\d+(?:-(?:beta|rc)\.\d+)?$/.test(release.version) || versions.has(release.version)) throw new Error('Versione non valida o duplicata');
    versions.add(release.version);
    if (!/^[a-f0-9]{40}$/.test(release.commit) || !['development', 'verified'].includes(release.channel)) throw new Error('Identità della build non valida');
    if (!Array.isArray(release.assets) || !Array.isArray(release.reportIds) || !Array.isArray(release.contributors)) throw new Error('Metadati della release incompleti');
    for (const asset of release.assets) {
      const url = new URL(asset.url);
      const prefix = `/${data.repository}/releases/download/${release.version}/`;
      if (!data.repository || url.origin !== 'https://github.com' || !url.pathname.startsWith(prefix) || url.username || url.password || url.search || url.hash) throw new Error('Download fuori dal repository della release');
      if (!/^[a-f0-9]{64}$/.test(asset.sha256) || !Number.isSafeInteger(asset.bytes) || asset.bytes <= 0) throw new Error('Checksum o dimensione mancanti');
    }
    for (const id of release.reportIds) {
      const report = data.reports.find((r) => r.id === id);
      if (!report || report.commit !== release.commit) throw new Error('Report riferito a una revisione diversa');
    }
    if (release.channel === 'verified' && (!release.assets.length || !release.reportIds.length || release.reportIds.some((id) => data.reports.find((r) => r.id === id)?.status !== 'accepted'))) throw new Error('Evidenze pubblicate insufficienti per la release verificata');
  }
  const reportIds = new Set();
  for (const report of data.reports) {
    if (!report.id || reportIds.has(report.id) || !['accepted', 'failed', 'inconclusive', 'not_run'].includes(report.status) || !/^[a-f0-9]{40}$/.test(report.commit)) throw new Error('Report non valido o duplicato');
    reportIds.add(report.id);
    const url = new URL(report.url);
    if (!data.repository || url.origin !== 'https://github.com' || !url.pathname.startsWith(`/${data.repository}/`) || url.username || url.password) throw new Error('Collegamento del report non valido');
  }
  return data;
}

export const statusLabel = {
  accepted: 'Run accepted', failed: 'Failed', inconclusive: 'Inconclusive', not_run: 'Not run',
};
