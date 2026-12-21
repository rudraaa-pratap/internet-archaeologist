import { readableError, type ApiError } from '../api/errors';

interface ErrorNoticeProps {
  error: ApiError;
}

export function ErrorNotice({ error }: ErrorNoticeProps) {
  const { title, message, code } = readableError(error);

  return (
    <div
      role="alert"
      className="rounded-md border border-red-200 bg-red-50 px-4 py-3 text-red-900"
    >
      <p className="font-semibold">{title}</p>
      <p className="mt-1 whitespace-pre-wrap break-words text-sm">{message}</p>
      <p className="mt-1 text-xs text-red-700">Code: {code}</p>
    </div>
  );
}
