import type { ScanStatus } from '../types/api';

export const POLL_INTERVAL_MS = 1500;

export function isTerminalStatus(status: ScanStatus): boolean {
  return status === 'completed' || status === 'cancelled' || status === 'failed';
}

export function isActiveStatus(status: ScanStatus): boolean {
  return status === 'queued' || status === 'running';
}

export function statusLabel(status: ScanStatus): string {
  switch (status) {
    case 'queued':
      return 'Queued';
    case 'running':
      return 'Running';
    case 'completed':
      return 'Completed';
    case 'cancelled':
      return 'Cancelled';
    case 'failed':
      return 'Failed';
  }
}
