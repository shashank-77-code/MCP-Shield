export async function requestJson(fetchImpl, url, options = {}) {
  const response = await fetchImpl(url, options);
  const contentType = response.headers?.get?.('content-type') || '';
  if (contentType && !contentType.toLowerCase().includes('application/json')) {
    throw new Error(`Server returned an invalid response (${response.status}) from ${url}: expected JSON.`);
  }
  let payload;
  try {
    payload = await response.json();
  } catch {
    throw new Error(`Server returned an invalid response (${response.status}) from ${url}: malformed or empty JSON.`);
  }
  if (!response.ok) {
    const detail = typeof payload?.detail === 'string' ? payload.detail : `Request failed (${response.status}).`;
    throw new Error(detail);
  }
  return payload;
}

export function gatewayDashboardPayload(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new Error('Gateway events response must be a JSON object.');
  }
  const { events = [], metrics, diagnostics } = payload;
  if (!Array.isArray(events)) {
    throw new Error('Gateway events response contains an invalid events list.');
  }
  if (!metrics || typeof metrics !== 'object' || Array.isArray(metrics)) {
    throw new Error('Gateway events response contains invalid metrics.');
  }
  if (diagnostics != null && (typeof diagnostics !== 'object' || Array.isArray(diagnostics))) {
    throw new Error('Gateway events response contains invalid diagnostics.');
  }
  return { events, metrics, diagnostics: diagnostics || {} };
}
