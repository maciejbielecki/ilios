import { useAgents, SystemSelect } from '../../components/filters';
import { CheckboxGroup, Disclosure, Field, Input, Select } from '../../components/ui';
import { durationWords } from '../integrations/notify';
import type { PlanForm } from './rolloutText';
import { t } from '../../i18n';

const SOAK = [30, 60, 240, 1440, 2880, 10_080] as const;

/** Who gets a new build first, and when the next stage begins. */
export function RolloutPlanFields({
  value: f,
  onChange,
  os,
  arch,
  errors,
}: {
  value: PlanForm;
  onChange: (f: PlanForm) => void;
  /** The computers a build is for. */
  os: string;
  arch: string;
  errors: Record<string, string>;
}) {
  const { agents } = useAgents();
  const set = (part: Partial<PlanForm>) => onChange({ ...f, ...part });
  const fitting = agents.filter((a) => a.status === 'active' && a.os_family === os && a.arch === arch);
  return (
    <div className="stack-sm">
      <div className="form-grid">
        <Field label={t('Try it first on')} htmlFor="ro-test" hint={t('Computers that you can reach easily if something goes wrong.')}>
          <Select
            id="ro-test"
            value={f.test}
            onChange={(e) => set({ test: e.target.value as PlanForm['test'] })}
            options={[
              { value: 'none', label: t('No test group') },
              { value: 'system', label: t('The computers of one system') },
              { value: 'agents', label: t('Computers I choose') },
            ]}
          />
        </Field>
        {f.test === 'system' ? (
          <Field label={t('System')} htmlFor="ro-system" required error={errors.test_system_id}>
            <SystemSelect id="ro-system" value={f.system} required onChange={(system) => set({ system })} />
          </Field>
        ) : null}
      </div>
      {f.test === 'agents' ? (
        <div role="group" aria-label={t('Test group')} className={errors.test_agents ? 'field field-invalid' : 'field'}>
          {fitting.length === 0 ? (
            <p className="muted small">{t('No computer has this operating system and architecture.')}</p>
          ) : (
            <div className="rollout-pick">
              <CheckboxGroup options={fitting.map((a) => ({ value: a.id, label: a.name || a.hostname }))} value={f.agents} onChange={(picked) => set({ agents: picked })} />
            </div>
          )}
          {errors.test_agents ? (
            <div className="field-error" role="alert">
              {errors.test_agents}
            </div>
          ) : null}
        </div>
      ) : null}
      <Disclosure title={t('Stages and limits')} defaultOpen={!!(errors.percents || errors.soak_minutes || errors.max_failed_percent)}>
        <div className="form-grid">
          <Field label={t('Stages (% of the computers)')} htmlFor="ro-percents" error={errors.percents} hint={t('All computers are always the last stage.')}>
            <Input id="ro-percents" value={f.percents} onChange={(e) => set({ percents: e.target.value })} />
          </Field>
          <Field label={t('Watch each stage for')} htmlFor="ro-soak" error={errors.soak_minutes} hint={t('The next stage begins when the updated computers have worked this long.')}>
            <Select id="ro-soak" value={String(f.soak_minutes)} onChange={(e) => set({ soak_minutes: Number(e.target.value) })} options={SOAK.map((m) => ({ value: String(m), label: durationWords(m * 60) }))} />
          </Field>
          <Field label={t('Stop when more than this many % fail')} htmlFor="ro-failed" error={errors.max_failed_percent} hint={t('With few computers, one failure is enough.')}>
            <Input id="ro-failed" inputMode="numeric" value={f.max_failed_percent} onChange={(e) => set({ max_failed_percent: e.target.value })} />
          </Field>
        </div>
      </Disclosure>
    </div>
  );
}
