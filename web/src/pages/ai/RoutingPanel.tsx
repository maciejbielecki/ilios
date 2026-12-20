import { useMemo, useState } from 'react';
import { Link } from 'react-router';
import { ArrowDown, ArrowUp, Plus, Save, X } from 'lucide-react';
import { api, asItems } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { ListResponse, LlmModel, LlmProvider, LlmRoute } from '../../api/types';
import { QueryState } from '../../components/QueryState';
import { useToast } from '../../components/Toasts';
import { Badge, Button, Checkbox, IconButton, Input, Select, Switch, Term, cx } from '../../components/ui';
import { humanize } from '../../lib/format';
import { applyOneModel, dirtyRoutes, formatTemperature, modelLabel, parseTemperature, routeChanged, verificationConflicts } from './routing';

interface SaveOutcome {
  task: string;
  error: string | null;
}

/**
 * Temperature as a text field: a native number input renders in the browser
 * locale ("0,2"), so the value is formatted ("0.20") and parsed here. Both
 * "," and "." are accepted when typing; an invalid entry is flagged and not
 * applied, and the field returns to the last valid value on blur.
 */
function TemperatureInput({ task, value, disabled, onChange }: { task: string; value: number; disabled: boolean; onChange: (v: number) => void }) {
  const [text, setText] = useState<string | null>(null);
  const parsed = text === null ? null : parseTemperature(text);
  const error = parsed && 'error' in parsed ? parsed.error : null;
  const id = `temp-err-${task}`;
  return (
    <>
      <Input
        aria-label={`Temperature for ${task}`}
        aria-invalid={error ? true : undefined}
        aria-describedby={error ? id : undefined}
        mono
        type="text"
        inputMode="decimal"
        autoComplete="off"
        disabled={disabled}
        value={text ?? formatTemperature(value)}
        onFocus={(e) => e.target.select()}
        onChange={(e) => {
          setText(e.target.value);
          const p = parseTemperature(e.target.value);
          if ('value' in p) onChange(p.value);
        }}
        onBlur={() => setText(null)}
      />
      {error ? (
        <div id={id} className="field-error" role="alert">
          {error}
        </div>
      ) : null}
    </>
  );
}

function RouteRow({
  route,
  stored,
  models,
  providers,
  canWrite,
  localOnly,
  error,
  conflict,
  onChange,
}: {
  /** The draft (or the stored route when untouched). */
  route: LlmRoute;
  stored: LlmRoute;
  models: LlmModel[];
  providers: Map<string, LlmProvider>;
  canWrite: boolean;
  localOnly: boolean;
  error: string | null;
  /** Other tasks that use this (verification) row's model while the policy forbids it. */
  conflict: string[];
  onChange: (next: LlmRoute) => void;
}) {
  const [addFb, setAddFb] = useState('');
  const r = route;
  const dirty = routeChanged(r, stored);
  const primary = models.find((m) => m.id === stored.model_id);
  const routeWarning = !stored.configured
    ? null
    : !stored.enabled
      ? null
      : stored.model_id === null
        ? 'No primary model'
        : localOnly && stored.is_local === false
          ? 'Primary model is not local (local-only mode)'
          : primary && !primary.enabled
            ? 'Primary model disabled'
            : primary && providers.get(primary.provider_id)?.enabled === false
              ? 'Provider disabled'
              : null;
  const options = models.map((m) => ({ value: m.id, label: modelLabel(m, providers) }));
  const nameOf = (id: string) => {
    const m = models.find((x) => x.id === id);
    return m ? modelLabel(m, providers) : `unknown model ${id.slice(0, 8)}`;
  };
  const dis = !canWrite;
  // The badge describes the saved route; while the row has unsaved edits say so.
  const savedLabel = (text: string) => (dirty ? `Saved: ${text.charAt(0).toLowerCase()}${text.slice(1)}` : text);
  const savedTitle = dirty ? 'The saved state of this task; your unsaved edits are not applied yet.' : undefined;
  const move = (i: number, d: -1 | 1) => {
    const arr = [...r.fallback_model_ids];
    const j = i + d;
    if (j < 0 || j >= arr.length) return;
    [arr[i], arr[j]] = [arr[j] as string, arr[i] as string];
    onChange({ ...r, fallback_model_ids: arr });
  };

  return (
    <tr className={cx('ai-route-row', dirty && !error && 'dirty', error && 'failed')}>
      <td>
        <strong>{humanize(r.task)}</strong>
        <div className="mono faint small">{r.task}</div>
        <div style={{ marginTop: 2 }}>
          {!stored.configured ? (
            <Badge tone="muted" title={savedTitle}>
              {savedLabel('Not configured')}
            </Badge>
          ) : stored.usable ? (
            <Badge tone="good" title={savedTitle}>
              {savedLabel('Usable')}
            </Badge>
          ) : (
            <Badge tone="warn" title={routeWarning ?? savedTitle ?? 'The AI router cannot serve this task with the current models and policy.'}>
              {savedLabel(`Not usable${routeWarning ? `: ${routeWarning}` : ''}`)}
            </Badge>
          )}
        </div>
        {conflict.length > 0 ? (
          <div className="ai-route-warning" role="alert">
            Uses the same model as {conflict.map(humanize).join(', ')}, but the policy “Verify with a different model” requires a different one.
          </div>
        ) : null}
        {error ? (
          <div className="ai-route-error" role="alert">
            Not saved: {error}
          </div>
        ) : null}
      </td>
      <td>
        <Switch checked={r.enabled} disabled={dis} onChange={(v) => onChange({ ...r, enabled: v })} label={<span className="sr-only">Enable {r.task}</span>} />
      </td>
      <td>
        <Select
          aria-label={`Primary model for ${r.task}`}
          disabled={dis}
          value={r.model_id ?? ''}
          onChange={(e) => onChange({ ...r, model_id: e.target.value || null })}
          placeholder="(no model)"
          options={options}
        />
      </td>
      <td>
        <ol className="stack-sm" style={{ margin: 0, paddingLeft: 18 }}>
          {r.fallback_model_ids.map((id, i) => (
            <li key={id}>
              <span className="row" style={{ flexWrap: 'nowrap', gap: 2 }}>
                <span className="small truncate grow">{nameOf(id)}</span>
                {canWrite ? (
                  <>
                    <IconButton label="Move up" disabled={i === 0} onClick={() => move(i, -1)}>
                      <ArrowUp size={12} />
                    </IconButton>
                    <IconButton label="Move down" disabled={i === r.fallback_model_ids.length - 1} onClick={() => move(i, 1)}>
                      <ArrowDown size={12} />
                    </IconButton>
                    <IconButton label="Remove fallback" onClick={() => onChange({ ...r, fallback_model_ids: r.fallback_model_ids.filter((x) => x !== id) })}>
                      <X size={12} />
                    </IconButton>
                  </>
                ) : null}
              </span>
            </li>
          ))}
        </ol>
        {canWrite ? (
          <div className="row" style={{ flexWrap: 'nowrap', marginTop: 4 }}>
            <Select
              aria-label={`Add fallback for ${r.task}`}
              value={addFb}
              onChange={(e) => setAddFb(e.target.value)}
              placeholder="Add fallback…"
              options={options.filter((o) => o.value !== r.model_id && !r.fallback_model_ids.includes(o.value))}
            />
            <IconButton
              label="Add fallback"
              disabled={!addFb}
              onClick={() => {
                onChange({ ...r, fallback_model_ids: [...r.fallback_model_ids, addFb] });
                setAddFb('');
              }}
            >
              <Plus size={14} />
            </IconButton>
          </div>
        ) : r.fallback_model_ids.length === 0 ? (
          <span className="muted">—</span>
        ) : null}
      </td>
      <td>
        <TemperatureInput task={r.task} value={r.temperature} disabled={dis} onChange={(v) => onChange({ ...r, temperature: v })} />
      </td>
      <td>
        <Input
          aria-label={`Max output tokens for ${r.task}`}
          mono
          type="number"
          min={1}
          disabled={dis}
          value={r.max_output_tokens}
          onChange={(e) => onChange({ ...r, max_output_tokens: Number(e.target.value) })}
        />
      </td>
    </tr>
  );
}

/**
 * Task routing as one draft: edits stay local until "Save routing", which
 * sends only the changed tasks. A task the server rejects keeps its draft and
 * shows the server message on its row; tasks that saved stay saved.
 */
export function RoutingPanel({ canWrite, localOnly, verifyDifferent = false }: { canWrite: boolean; localOnly: boolean; verifyDifferent?: boolean }) {
  const toast = useToast();
  const routesQ = useApiQuery<ListResponse<LlmRoute>>('/ai/routes');
  const modelsQ = useApiQuery<ListResponse<LlmModel>>('/ai/models');
  const provQ = useApiQuery<ListResponse<LlmProvider>>('/ai/providers');
  const models = asItems(modelsQ.data);
  const providers = useMemo(() => new Map(asItems(provQ.data).map((p) => [p.id, p])), [provQ.data]);
  const [drafts, setDrafts] = useState<Record<string, LlmRoute>>({});
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [allModel, setAllModel] = useState('');
  const [alsoEnable, setAlsoEnable] = useState(false);

  const stored = asItems(routesQ.data);
  const dirty = dirtyRoutes(stored, drafts);
  const failedTasks = Object.keys(errors);
  const conflicts = verifyDifferent ? verificationConflicts(stored.map((s) => drafts[s.task] ?? s)) : [];

  const save = useApiMutation(
    async (rows: LlmRoute[]): Promise<SaveOutcome[]> =>
      Promise.all(
        rows.map(async (r) => {
          try {
            await api.put<LlmRoute>(`/ai/routes/${r.task}`, { enabled: r.enabled, model_id: r.model_id, fallback_model_ids: r.fallback_model_ids, temperature: r.temperature, max_output_tokens: r.max_output_tokens });
            return { task: r.task, error: null };
          } catch (e) {
            return { task: r.task, error: e instanceof Error ? e.message : String(e) };
          }
        }),
      ),
    {
      invalidate: ['/ai/routes', '/ai/status'],
      onSuccess: (outcomes) => {
        const failed = outcomes.filter((o) => o.error !== null);
        const okTasks = new Set(outcomes.filter((o) => o.error === null).map((o) => o.task));
        setDrafts((d) => Object.fromEntries(Object.entries(d).filter(([t]) => !okTasks.has(t))));
        setErrors(Object.fromEntries(failed.map((o) => [o.task, o.error as string])));
        if (failed.length === 0) toast.success(outcomes.length === 1 ? 'Routing saved' : `Routing saved for ${outcomes.length} tasks`);
        else toast.error('Some routes were not saved', `Failed: ${failed.map((o) => humanize(o.task)).join(', ')}. The others were saved.`);
      },
    },
  );

  function setRow(task: string, next: LlmRoute) {
    const base = stored.find((s) => s.task === task);
    setDrafts((d) => {
      const copy = { ...d };
      if (base && !routeChanged(next, base)) delete copy[task];
      else copy[task] = next;
      return copy;
    });
    setErrors((e) => {
      if (!(task in e)) return e;
      const copy = { ...e };
      delete copy[task];
      return copy;
    });
  }

  function applyAll() {
    if (!allModel) return;
    const next = applyOneModel(
      stored.map((s) => drafts[s.task] ?? s),
      allModel,
      verifyDifferent ? ['verification'] : [],
      alsoEnable,
    );
    for (const r of next) setRow(r.task, r);
  }

  function discard() {
    setDrafts({});
    setErrors({});
  }

  return (
    <QueryState query={routesQ}>
      {() => (
        <>
          {models.length === 0 && !modelsQ.isPending ? (
            <div className="banner banner-info">
              No models are configured yet. Add a provider and its models under <Link to="/ai/providers">Providers &amp; models</Link>.
            </div>
          ) : null}
          {canWrite && models.length > 0 ? (
            <div className="ai-routing-bar">
              <div className="ai-routing-bulk">
                <Select
                  aria-label="Model for all tasks"
                  value={allModel}
                  onChange={(e) => setAllModel(e.target.value)}
                  placeholder="Use one model for all tasks…"
                  options={models.map((m) => ({ value: m.id, label: modelLabel(m, providers) }))}
                />
                <Button size="sm" disabled={!allModel} onClick={applyAll}>
                  Apply to all tasks
                </Button>
                <Checkbox checked={alsoEnable} onChange={setAlsoEnable} label="Also turn on tasks that are currently off" />
              </div>
              {verifyDifferent ? (
                <div className="small muted">
                  Verification keeps its own model because the policy requires a different one.
                </div>
              ) : null}
            </div>
          ) : null}
          <div className="table-wrap">
            <table className="table ai-routing-table">
              <colgroup>
                <col style={{ width: '20%' }} />
                <col style={{ width: 70 }} />
                <col style={{ width: '24%' }} />
                <col />
                <col style={{ width: 110 }} />
                <col style={{ width: 120 }} />
              </colgroup>
              <thead>
                <tr>
                  <th>Task</th>
                  <th>Enabled</th>
                  <th>Model</th>
                  <th>Fallbacks (in order)</th>
                  <th>
                    <Term help="How varied the answers are. Lower is more predictable; 0 to 2.">Temperature</Term>
                  </th>
                  <th>Max output</th>
                </tr>
              </thead>
              <tbody>
                {stored.map((s) => (
                  <RouteRow
                    key={s.task}
                    route={drafts[s.task] ?? s}
                    stored={s}
                    models={models}
                    providers={providers}
                    canWrite={canWrite}
                    localOnly={localOnly}
                    error={errors[s.task] ?? null}
                    conflict={s.task === 'verification' ? conflicts : []}
                    onChange={(next) => setRow(s.task, next)}
                  />
                ))}
              </tbody>
            </table>
          </div>
          {canWrite ? (
            <div className="ai-routing-footer">
              <Button variant="primary" icon={<Save size={14} />} disabled={dirty.length === 0} loading={save.isPending} onClick={() => save.mutate(dirty)}>
                Save routing
              </Button>
              <Button variant="ghost" disabled={dirty.length === 0 && failedTasks.length === 0} onClick={discard}>
                Discard
              </Button>
              {dirty.length > 0 ? (
                <Badge tone="warn">
                  Unsaved changes ({dirty.length} {dirty.length === 1 ? 'task' : 'tasks'})
                </Badge>
              ) : null}
              {failedTasks.length > 0 ? (
                <span className="small" style={{ color: 'var(--bad)' }} role="status">
                  Not saved: {failedTasks.map(humanize).join(', ')}. The other changes were saved.
                </span>
              ) : null}
            </div>
          ) : null}
        </>
      )}
    </QueryState>
  );
}
