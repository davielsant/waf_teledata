// k6 latency baseline: benign GET with query string + small JSON POST, alternating.
// Target Host header comes from env HOST (nowaf.test | detect.test | block.test).
import http from 'k6/http';
import { check } from 'k6';

export const options = {
  vus: Number(__ENV.VUS || 20),
  duration: __ENV.DURATION || '30s',
  summaryTrendStats: ['avg', 'med', 'p(95)', 'p(99)', 'max'],
};

const host = __ENV.HOST;
const base = 'http://127.0.0.1:8080';
const body = JSON.stringify({
  customer: { id: 4821, name: 'Ana Perez', email: 'ana@example.org' },
  items: Array.from({ length: 10 }, (_, i) => ({ sku: `SKU-${1000 + i}`, qty: i + 1, price: 9.99 })),
  note: 'Please deliver after 5pm',
});

export default function () {
  const mode = __ENV.MODE || 'mixed'; // mixed | get | post
  const doGet = mode === 'get' || (mode === 'mixed' && __ITER % 2 === 0);
  const res = doGet
    ? http.get(`${base}/products?page=2&sort=price&category=shoes`, { headers: { Host: host } })
    : http.post(`${base}/api/orders`, body, { headers: { Host: host, 'Content-Type': 'application/json' } });
  check(res, { 'status 200': (r) => r.status === 200 });
}
