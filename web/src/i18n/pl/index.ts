import type { Dictionary } from '..';
import { ai } from './ai';
import { agents } from './agents';
import { common } from './common';
import { events } from './events';
import { hostActions } from './hostActions';
import { incidents } from './incidents';
import { integrations } from './integrations';
import { intake } from './intake';
import { login } from './login';
import { modules } from './modules';
import { moduleTexts } from './moduleTexts';
import { operations } from './operations';
import { overview } from './overview';
import { reports } from './reports';
import { rules } from './rules';
import { sentences as serverSentences } from './sentences';
import { settings } from './settings';

export { codes } from './codes';

/** One file per area; a text that several areas use stands in `common`. */
export const AREAS: Record<string, Dictionary> = { common, overview, incidents, agents, events, rules, ai, integrations, modules, reports, settings, operations, login, intake, hostActions };

export const texts: Dictionary = Object.assign({}, ...Object.values(AREAS));

/** Whole sentences written by the server, see `tServer`; the first that fits is used. */
export const sentences: Record<string, string> = { ...serverSentences, ...moduleTexts };
