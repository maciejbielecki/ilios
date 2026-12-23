// An id that is no agent can be a device: events, incidents and suppressions name both by `agent_id`, and a link that
// does not know the kind arrives on the page of an agent.

import { Navigate } from 'react-router';
import type { UseQueryResult } from '@tanstack/react-query';
import { useApiQuery } from '../../api/hooks';
import { sourcePath, type Device } from '../../api/intake';
import { QueryState } from '../../components/QueryState';

export function DeviceInstead({ id, agent }: { id: string; agent: UseQueryResult<unknown> }) {
  const device = useApiQuery<Device>(`/devices/${id}`, undefined, { retry: false });
  if (device.data) return <Navigate to={sourcePath(id, 'device')} replace />;
  return device.isPending ? null : <QueryState query={agent}>{() => null}</QueryState>;
}
