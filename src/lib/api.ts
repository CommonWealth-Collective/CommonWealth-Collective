export type Session = { email: string; sub: string; accessToken: string; reportedName?: string }

// Keep the access token on this site only. The Fetch options deliberately
// reject redirects/cross-origin requests and avoid cookies and cached responses.
export async function api<T>(
  session: Session | null, path: string, method: 'GET' | 'POST' | 'PUT' = 'GET', body?: unknown,
): Promise<T> {
  if (!path.startsWith('/api/')) throw new Error('Invalid API path.')
  const headers = new Headers({ Accept: 'application/json' })
  if (session) headers.set('Authorization', 'Bearer ' + session.accessToken)
  if (body !== undefined) headers.set('Content-Type', 'application/json')
  const response = await fetch(path, {
    method, headers, body: JSON.stringify(body), redirect: 'error', cache: 'no-store',
    credentials: 'omit', mode: 'same-origin',
  })
  if (response.status === 401) throw new Error('Your session has expired. Sign in again.')
  if (response.status === 403) throw new Error('Your account does not have access to this feature.')
  if (response.status === 429) throw new Error('Too many requests. Please wait and try again.')
  if (response.status === 204) return undefined as T
  // A reverse-proxy HTML error page is not an API payload; never surface its
  // content or try to parse it as a privileged application response.
  if (response.status >= 500 || !response.headers.get('Content-Type')?.includes('application/json')) {
    throw new Error('Service unavailable. Please try again later.')
  }
  const data = await response.json()
  if (!response.ok) throw new Error(typeof data?.error === 'string' ? data.error : 'Request failed.')
  return data as T
}
