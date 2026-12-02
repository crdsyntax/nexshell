import { ipc } from '@/lib/api'
import type {
  CloudConfigInput,
  CloudConfigView,
  CloudPullOutcome,
  CloudPushOutcome,
  CloudStatus,
  CloudTestResult,
} from '@/types'

export const cloudService = {
  getConfig: () => ipc.invoke<CloudConfigView>('cloud_get_config'),
  setConfig: (input: CloudConfigInput) =>
    ipc.invoke<CloudConfigView>('cloud_set_config', { input }),
  test: (baseUrl?: string, token?: string) =>
    ipc.invoke<CloudTestResult>('cloud_test', { baseUrl, token }),
  status: () => ipc.invoke<CloudStatus>('cloud_status'),
  push: (force = false) => ipc.invoke<CloudPushOutcome>('cloud_push', { force }),
  pull: () => ipc.invoke<CloudPullOutcome>('cloud_pull'),
}
