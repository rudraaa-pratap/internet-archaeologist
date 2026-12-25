export interface ApiErrorOptions {
  status: number | null;
  code: string;
}

/** One error type for HTTP errors, structured backend errors, and network failures. */
export class ApiError extends Error {
  readonly status: number | null;
  readonly code: string;

  constructor(message: string, options: ApiErrorOptions) {
    super(message);
    this.name = 'ApiError';
    this.status = options.status;
    this.code = options.code;
  }
}

const ERROR_TITLES: Record<string, string> = {
  INVALID_URL: 'Invalid URL',
  BLOCKED_TARGET: 'Target blocked',
  INVALID_CONFIG: 'Invalid scan settings',
  SCAN_ALREADY_RUNNING: 'A scan is already running',
  SCAN_NOT_FOUND: 'Scan not found',
  NETWORK_ERROR: 'Connection problem',
  INVALID_RESPONSE: 'Unexpected server response',
  INVALID_VIEW: 'Invalid graph view',
  DOMAIN_REQUIRED: 'Domain required',
  UNKNOWN_DOMAIN: 'Unknown domain',
  PAGE_NOT_FOUND: 'Page not found',
  BASE_SCAN_REQUIRED: 'Baseline scan required',
  SCAN_ACTIVE: 'Scan is still active',
  REPLAY_ALREADY_RUNNING: 'Replay already running',
  REPLAY_FAILED: 'Replay failed',
};

export function errorTitle(code: string): string {
  return ERROR_TITLES[code] ?? 'Request failed';
}

export function readableError(error: ApiError): { title: string; message: string; code: string } {
  return {
    title: errorTitle(error.code),
    message: error.message,
    code: error.code,
  };
}

export function toApiError(error: unknown): ApiError {
  if (error instanceof ApiError) {
    return error;
  }
  return new ApiError('An unexpected error occurred. Please try again.', {
    status: null,
    code: 'UNKNOWN_ERROR',
  });
}
