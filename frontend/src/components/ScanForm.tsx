import { useState, type FormEvent } from 'react';
import type { ApiError } from '../api/errors';
import type { ScanRequest } from '../types/api';
import { ErrorNotice } from './ErrorNotice';
import {
  defaultScanFormValues,
  SCAN_LIMITS,
  validateScanForm,
  type ScanFormErrors,
  type ScanFormValues,
} from './scanFormLogic';

interface ScanFormProps {
  disabled: boolean;
  isSubmitting: boolean;
  error: ApiError | null;
  onSubmit: (request: ScanRequest) => void;
}

export function ScanForm({ disabled, isSubmitting, error, onSubmit }: ScanFormProps) {
  const [values, setValues] = useState<ScanFormValues>(defaultScanFormValues);
  const [errors, setErrors] = useState<ScanFormErrors>({});

  const submitDisabled = disabled || isSubmitting;

  function updateField(field: keyof ScanFormValues, value: string): void {
    setValues((previous) => ({ ...previous, [field]: value }));
    setErrors((previous) => {
      if (!(field in previous)) {
        return previous;
      }
      const next = { ...previous };
      delete next[field];
      return next;
    });
  }

  function handleSubmit(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    if (submitDisabled) {
      return;
    }
    const validation = validateScanForm(values);
    if (!validation.ok) {
      setErrors(validation.errors);
      return;
    }
    setErrors({});
    onSubmit(validation.request);
  }

  return (
    <section
      aria-labelledby="scan-form-heading"
      className="rounded-lg border border-slate-200 bg-white p-6 shadow-sm"
    >
      <h2 id="scan-form-heading" className="text-lg font-semibold text-slate-900">
        New scan
      </h2>

      <form className="mt-4 space-y-4" noValidate onSubmit={handleSubmit}>
        <div>
          <label htmlFor="scan-url" className="block text-sm font-medium text-slate-800">
            URL
          </label>
          <input
            id="scan-url"
            name="url"
            type="text"
            inputMode="url"
            autoComplete="off"
            placeholder="http://127.0.0.1:8001/"
            value={values.url}
            onChange={(event) => updateField('url', event.target.value)}
            aria-invalid={errors.url !== undefined}
            aria-describedby={errors.url !== undefined ? 'scan-url-help scan-url-error' : 'scan-url-help'}
            className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 shadow-sm focus:border-slate-500 focus:outline-none focus:ring-1 focus:ring-slate-500"
          />
          <p id="scan-url-help" className="mt-1 text-xs text-slate-600">
            The scanner is still fixture-only. Use the fixture site, for example http://127.0.0.1:8001/.
          </p>
          {errors.url !== undefined && (
            <p id="scan-url-error" className="mt-1 text-sm text-red-700">
              {errors.url}
            </p>
          )}
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <label htmlFor="scan-max-pages" className="block text-sm font-medium text-slate-800">
              Max pages
            </label>
            <input
              id="scan-max-pages"
              name="max_pages"
              type="number"
              step={1}
              min={SCAN_LIMITS.minPages}
              max={SCAN_LIMITS.maxPages}
              value={values.maxPages}
              onChange={(event) => updateField('maxPages', event.target.value)}
              aria-invalid={errors.maxPages !== undefined}
              aria-describedby={
                errors.maxPages !== undefined
                  ? 'scan-max-pages-help scan-max-pages-error'
                  : 'scan-max-pages-help'
              }
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 shadow-sm focus:border-slate-500 focus:outline-none focus:ring-1 focus:ring-slate-500"
            />
            <p id="scan-max-pages-help" className="mt-1 text-xs text-slate-600">
              Server limit: 1–50 pages (cap 50). Values outside the limit are clamped with a warning.
            </p>
            {errors.maxPages !== undefined && (
              <p id="scan-max-pages-error" className="mt-1 text-sm text-red-700">
                {errors.maxPages}
              </p>
            )}
          </div>

          <div>
            <label htmlFor="scan-max-depth" className="block text-sm font-medium text-slate-800">
              Max depth
            </label>
            <input
              id="scan-max-depth"
              name="max_depth"
              type="number"
              step={1}
              min={SCAN_LIMITS.minDepth}
              max={SCAN_LIMITS.maxDepth}
              value={values.maxDepth}
              onChange={(event) => updateField('maxDepth', event.target.value)}
              aria-invalid={errors.maxDepth !== undefined}
              aria-describedby={
                errors.maxDepth !== undefined
                  ? 'scan-max-depth-help scan-max-depth-error'
                  : 'scan-max-depth-help'
              }
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 shadow-sm focus:border-slate-500 focus:outline-none focus:ring-1 focus:ring-slate-500"
            />
            <p id="scan-max-depth-help" className="mt-1 text-xs text-slate-600">
              Server limit: 0–3 (cap depth 3). Values outside the limit are clamped with a warning.
            </p>
            {errors.maxDepth !== undefined && (
              <p id="scan-max-depth-error" className="mt-1 text-sm text-red-700">
                {errors.maxDepth}
              </p>
            )}
          </div>
        </div>

        {disabled && (
          <p className="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-sm text-amber-900">
            A scan is already in progress. Wait for it to finish or cancel it before starting another.
          </p>
        )}

        {error !== null && <ErrorNotice error={error} />}

        <div>
          <button
            type="submit"
            disabled={submitDisabled}
            className="rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-700 disabled:cursor-not-allowed disabled:bg-slate-400"
          >
            {isSubmitting ? 'Starting scan…' : 'Start scan'}
          </button>
        </div>
      </form>
    </section>
  );
}
