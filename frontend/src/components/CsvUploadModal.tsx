import { useState, type ChangeEvent } from 'react';
import { CheckCircle2, Download, FileSpreadsheet, Upload, X } from 'lucide-react';
import { api, ApiError } from '../api';
import type { UploadCsvResponse } from '../types';

const SAMPLE_SCENARIOS = [
  { id: 'apt', label: 'APT kill-chain', hint: '~510 flows' },
  { id: 'ddos', label: 'DDoS + stealth APT', hint: '~1,010 flows' },
  { id: 'fp_stress', label: 'False-positive test', hint: '~610 flows' },
  { id: 'full', label: 'Full demo stream', hint: '~10.4k flows' },
] as const;

interface CsvUploadModalProps {
  onClose: () => void;
  onUploaded: (result: UploadCsvResponse) => void;
}

export function CsvUploadModal({ onClose, onUploaded }: CsvUploadModalProps) {
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<UploadCsvResponse | null>(null);

  function handleFileChange(e: ChangeEvent<HTMLInputElement>) {
    setError(null);
    setSuccess(null);
    const chosen = e.target.files?.[0] ?? null;
    if (chosen && !chosen.name.toLowerCase().endsWith('.csv')) {
      setError('Only .csv files are accepted.');
      setFile(null);
      return;
    }
    if (chosen && chosen.size > 50 * 1024 * 1024) {
      setError('File exceeds the 50 MB upload cap.');
      setFile(null);
      return;
    }
    setFile(chosen);
  }

  async function handleUpload() {
    if (!file) return;
    setBusy(true);
    setError(null);
    try {
      const res = await api.uploadCsv(file);
      setSuccess(res);
      onUploaded(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Upload failed.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      style={{ backgroundColor: 'rgba(9, 9, 11, 0.85)', backdropFilter: 'blur(6px)' }}
      role="dialog"
      aria-modal="true"
      aria-labelledby="csv-upload-title"
    >
      <div className="w-full max-w-md rounded-xl border border-line bg-surface p-5">
        <div className="flex items-start justify-between gap-3">
          <div>
            <h2 id="csv-upload-title" className="text-sm font-semibold text-ink">
              Ingest CIC-IDS2017 CSV
            </h2>
            <p className="mt-0.5 text-xs text-muted">
              Admin-only upload. Enforces extension, MIME, 50 MB cap, path sanitization, and required header checks.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close upload dialog"
            className="rounded-md p-1 text-muted hover:bg-elevated hover:text-ink"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <label
          htmlFor="csv-file-input"
          className="mt-4 flex cursor-pointer flex-col items-center justify-center rounded-lg border border-dashed border-line-strong bg-canvas px-4 py-8 text-center transition-colors hover:border-ink/40"
        >
          <FileSpreadsheet className="h-6 w-6 text-muted" />
          <span className="mt-2 text-xs font-medium text-ink">
            {file ? file.name : 'Choose a TrafficLabelling CSV file'}
          </span>
          <span className="mt-1 text-[11px] text-muted">
            {file ? `${(file.size / 1024).toFixed(1)} KB selected` : 'Max 50 MB · UTF-8 CSV with CIC-IDS2017 headers'}
          </span>
          <input
            id="csv-file-input"
            type="file"
            accept=".csv,text/csv"
            className="sr-only"
            onChange={handleFileChange}
          />
        </label>

        {error && (
          <div
            role="alert"
            className="mt-3 rounded-md border px-3 py-2 text-xs text-critical"
            style={{
              backgroundColor: 'var(--risk-critical-soft)',
              borderColor: 'var(--risk-critical-border)',
            }}
          >
            {error}
          </div>
        )}

        {success && (
          <div
            role="status"
            className="mt-3 flex items-start gap-2 rounded-md border px-3 py-2 text-xs text-emerald"
            style={{
              backgroundColor: 'var(--risk-emerald-soft)',
              borderColor: 'var(--risk-emerald-border)',
            }}
          >
            <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            <span>{success.message}</span>
          </div>
        )}

        <div className="mt-4 rounded-lg border border-line bg-canvas p-3">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-ink">Need a test CSV?</span>
            <span className="text-[11px] text-muted">CIC-IDS2017 schema</span>
          </div>
          <div className="mt-2 grid grid-cols-2 gap-1.5">
            {SAMPLE_SCENARIOS.map((sc) => (
              <a
                key={sc.id}
                href={`/api/dataset/sample-csv?scenario=${sc.id}`}
                download
                className="flex items-center justify-between rounded-md border border-line bg-surface px-2.5 py-1.5 text-[11px] text-ink-secondary transition-colors hover:border-line-strong hover:text-ink"
              >
                <span className="inline-flex items-center gap-1.5 truncate font-medium">
                  <Download className="h-3 w-3 shrink-0 text-muted" />
                  {sc.label}
                </span>
                <span className="ml-1 shrink-0 text-[10px] text-muted">{sc.hint}</span>
              </a>
            ))}
          </div>
        </div>

        <div className="mt-4 flex items-center justify-end gap-2">
          <button
            type="button"
            onClick={onClose}
            className="h-9 rounded-md border border-line bg-elevated px-3 text-xs font-medium text-ink hover:bg-hover"
          >
            Close
          </button>
          <button
            type="button"
            disabled={!file || busy}
            onClick={handleUpload}
            className="inline-flex h-9 items-center gap-1.5 rounded-md bg-ink px-4 text-xs font-medium text-canvas hover:opacity-90 disabled:opacity-40"
          >
            <Upload className="h-3.5 w-3.5" />
            {busy ? 'Retraining & correlating...' : 'Upload & correlate'}
          </button>
        </div>
      </div>
    </div>
  );
}
