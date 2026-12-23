import { ApiError } from './errors';
import { isAbortError, isRecord } from './guards';
import type { ErrorResponse } from '../types/api';

function isErrorResponse(value: unknown): value is ErrorResponse {
  if (!isRecord(value) || !isRecord(value.error)) {
    return false;
  }
  return typeof value.error.code === 'string' && typeof value.error.message === 'string';
}

export async function readJsonResponse(response: Response): Promise<unknown> {
  const text = await response.text();
  if (text.length === 0) {
    return null;
  }
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return undefined;
  }
}

/** Map a non-OK HTTP response plus its parsed payload to the shared ApiError shape. */
export function responseApiError(response: Response, payload: unknown): ApiError {
  if (isErrorResponse(payload)) {
    return new ApiError(payload.error.message, {
      status: response.status,
      code: payload.error.code,
    });
  }
  return new ApiError(`The server returned HTTP ${response.status}.`, {
    status: response.status,
    code: `HTTP_${response.status}`,
  });
}

export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  let response: Response;

  try {
    const headers = new Headers(init.headers);
    headers.set('Accept', 'application/json');
    if (init.body !== undefined && !headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json');
    }
    response = await fetch(path, { ...init, headers });
  } catch (error) {
    if (isAbortError(error)) {
      throw error;
    }
    throw new ApiError(
      'Could not reach the backend API. Check that the server is running on port 8000 and try again.',
      { status: null, code: 'NETWORK_ERROR' },
    );
  }

  let payload: unknown;
  try {
    payload = await readJsonResponse(response);
  } catch (error) {
    if (isAbortError(error)) {
      throw error;
    }
    throw new ApiError('The connection was interrupted while reading the response.', {
      status: response.status,
      code: 'NETWORK_ERROR',
    });
  }

  if (!response.ok) {
    throw responseApiError(response, payload);
  }

  if (payload === undefined || payload === null) {
    throw new ApiError('The server returned an empty or invalid response.', {
      status: response.status,
      code: 'INVALID_RESPONSE',
    });
  }

  return payload as T;
}
