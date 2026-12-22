import { interpretationLabel, interpretationTone } from './intelligenceModel';

interface InterpretationBadgeProps {
  interpretation: string;
}

const TONE_CLASSES: Record<ReturnType<typeof interpretationTone>, string> = {
  observed: 'border-sky-200 bg-sky-50 text-sky-800',
  inferred: 'border-violet-200 bg-violet-50 text-violet-800',
  unknown: 'border-slate-300 bg-slate-100 text-slate-700',
};

export function InterpretationBadge({ interpretation }: InterpretationBadgeProps) {
  return (
    <span
      className={`inline-flex shrink-0 rounded-full border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${TONE_CLASSES[interpretationTone(interpretation)]}`}
    >
      {interpretationLabel(interpretation)}
    </span>
  );
}
