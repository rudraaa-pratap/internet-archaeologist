import { readableError, type ApiError } from '../api/errors';

interface ErrorNoticeProps {
  error: ApiError;
}

export function ErrorNotice({ error }: ErrorNoticeProps) {
  const { title, message, code } = readableError(error);

  return (
    <div
      role="alert"
      className="error-notice"
    >
      <p className="font-semibold">{title}</p>
      <p className="mt-1 whitespace-pre-wrap break-words text-sm">{message}</p>
      <p className="mt-1 font-mono text-[0.68rem] tracking-wide text-red-700/80">Code: {code}</p>
    </div>
  );
}
