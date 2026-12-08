// k6 latency baseline: benign GET with query string + small JSON POST, alternating.
// Target Host header comes from env HOST (nowaf.test | detect.test | block.test).
import http from 'k6/http';
import { check } from 'k6';
import { Trend } from 'k6/metrics';

export const options = {
  vus: Number(__ENV.VUS || 20),
  duration: __ENV.DURATION || '30s',
  summaryTrendStats: ['avg', 'med', 'p(95)', 'p(99)', 'max'],
};

const host = __ENV.HOST;
// Body shape: ITEMS sets the field count (10 = 514 bytes / 34 fields, the default; each item adds 3 fields),
// PAD adds that many bytes of plain text to one field, so size and field count can be varied independently.
const items = Number(__ENV.ITEMS || 10);
const pad = Number(__ENV.PAD || 0);
const bodyBytes = new Trend('body_bytes');
// TARGET: WAF address. Default = same network namespace (bench.sh); bench-remote.sh passes the LAN address.
const base = __ENV.TARGET || 'http://127.0.0.1:8080';
const body = JSON.stringify({
  customer: { id: 4821, name: 'Ana Perez', email: 'ana@example.org' },
  items: Array.from({ length: items }, (_, i) => ({ sku: `SKU-${1000 + i}`, qty: i + 1, price: 9.99 })),
  note: 'Please deliver after 5pm' + ' leave it with the neighbour'.repeat(Math.ceil(pad / 28)).slice(0, pad),
});

export default function () {
  const mode = __ENV.MODE || 'mixed'; // mixed | get | post
  const doGet = mode === 'get' || (mode === 'mixed' && __ITER % 2 === 0);
  const res = doGet
    ? http.get(`${base}/products?page=2&sort=price&category=shoes`, { headers: { Host: host } })
    : http.post(`${base}/api/orders`, body, { headers: { Host: host, 'Content-Type': 'application/json' } });
  if (!doGet) bodyBytes.add(body.length);
  check(res, { 'status 200': (r) => r.status === 200 });
}
