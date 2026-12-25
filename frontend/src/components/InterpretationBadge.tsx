import { interpretationLabel, interpretationTone } from './intelligenceModel';

interface InterpretationBadgeProps {
  interpretation: string;
}

const TONE_CLASSES: Record<ReturnType<typeof interpretationTone>, string> = {
  observed: 'border-teal-700/25 bg-teal-50 text-teal-900',
  inferred: 'border-violet-700/25 bg-violet-50 text-violet-900',
  unknown: 'border-slate-300 bg-slate-100 text-slate-700',
};

const DOT_CLASSES: Record<ReturnType<typeof interpretationTone>, string> = {
  observed: 'bg-teal-700',
  inferred: 'bg-violet-700',
  unknown: 'bg-slate-500',
};

export function InterpretationBadge({ interpretation }: InterpretationBadgeProps) {
  const tone = interpretationTone(interpretation);
  return (
    <span
      className={`inline-flex shrink-0 items-center gap-1.5 rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-[0.08em] ${TONE_CLASSES[tone]}`}
    >
      <span aria-hidden="true" className={`inline-block h-1.5 w-1.5 rounded-full ${DOT_CLASSES[tone]}`} />
      {interpretationLabel(interpretation)}
    </span>
  );
}
