import { downloadFile, errorMessage } from '../../api/client';
import type { Report } from '../../api/types';

/** `GET /reports/{id}?download=1`; the server's Content-Disposition name wins over the fallback. */
export async function downloadReport(r: Pick<Report, 'id' | 'title' | 'format'>, onError: (msg: string) => void): Promise<void> {
  const ext = r.format === 'html' ? 'html' : r.format === 'json' ? 'json' : 'md';
  try {
    await downloadFile(`/reports/${r.id}`, { download: 1 }, `${(r.title || 'report').replace(/[^\w.-]+/g, '_')}.${ext}`);
  } catch (e) {
    onError(errorMessage(e));
  }
}
