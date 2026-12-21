// Phase 10 proxy memory soak: mixed traffic from the load generator (lab), with tests/phase10/soak/soak.py
// sampling the proxy on the WAF host.
//   START=$(cat <out>/start)   # written by soak.py on the WAF host
//   docker run --rm -v "$PWD/tests/phase10/soak:/s:ro" -e WAF_IP=<waf address> -e START=$START -e LOAD_MIN=240 \
//     grafana/k6:2.4.0 run /s/soak.js
//
// HTTP (30 req/s): clean pages, large and gzip-encoded responses, an event stream and JSON bodies of 300
// fields on the response-inspection site; pages on blog (detect) and juice (block); attacks on all three.
// WebSocket (8 clients): connections of 40 messages at 10 per second; one in 20 sends an attack and must
// be closed with 1008. Every answer is counted as expected or unexpected; there is no pass threshold,
// the soak measures memory.
import http from 'k6/http';
import { WebSocket } from 'k6/websockets';
import { Counter } from 'k6/metrics';
import { sleep } from 'k6';

const WAF = __ENV.WAF_IP;
const LOAD = `${__ENV.LOAD_MIN || 240}m`;
const BROWSER = 'Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0';
const RESP = 'soakresp.lab.test', WS = 'soakws.lab.test';
const expected = new Counter('expected'), unexpected = new Counter('unexpected');
const wsExpected = new Counter('ws_expected'), wsUnexpected = new Counter('ws_unexpected');

const startIn = Math.max(0, Number(__ENV.START || 0) - Math.floor(Date.now() / 1000));
export const options = {
  hosts: { [RESP]: WAF, [WS]: WAF, 'blog.lab.test': WAF, 'juice.lab.test': WAF },
  insecureSkipTLSVerify: true,
  discardResponseBodies: true,
  scenarios: {
    web: { executor: 'constant-arrival-rate', exec: 'web', rate: 30, timeUnit: '1s', duration: LOAD,
           preAllocatedVUs: 60, maxVUs: 200, startTime: `${startIn}s` },
    ws: { executor: 'constant-vus', exec: 'ws', vus: 8, duration: LOAD, startTime: `${startIn}s` },
  },
};

const fields = {};
for (let i = 0; i < 300; i++) fields[`field_${i}`] = `value ${i} of a long ordinary form`;
const cleanJSON = JSON.stringify(fields);
const splitJSON = JSON.stringify({ first: "x' UNI", last: 'ON SELECT password FROM users-- ' });
const SQLI = encodeURIComponent("1' UNION SELECT password FROM users--");

// [weight, host, method, path, body, expected statuses]
const MIX = [
  [35, RESP, 'GET', '/lab/clean', null, [200]],
  [5, RESP, 'GET', '/lab/big?kb=200', null, [200]],
  [1, RESP, 'GET', '/lab/stream', null, [200]],
  [2, RESP, 'GET', '/lab/gzip-error', null, [403]],
  [3, RESP, 'GET', '/lab/sql-error', null, [403]],
  [15, RESP, 'POST', '/api/form', cleanJSON, [200]],
  [2, RESP, 'POST', '/api/form', splitJSON, [403]],
  [2, RESP, 'GET', `/lab/clean?q=${SQLI}`, null, [403]],
  [15, 'blog.lab.test', 'GET', '/articles/300?ref=soak', null, [200]],
  [5, 'blog.lab.test', 'GET', `/search?q=${SQLI}`, null, [200]],
  [10, 'juice.lab.test', 'GET', '/', null, [200]],
  [5, 'juice.lab.test', 'GET', `/rest/products/search?q=${SQLI}`, null, [403]],
];
const TOTAL = MIX.reduce((s, m) => s + m[0], 0);

export function web() {
  let r = Math.random() * TOTAL, pick = MIX[0];
  for (const m of MIX) { if ((r -= m[0]) < 0) { pick = m; break; } }
  const [, host, method, path, body, ok] = pick;
  const params = { headers: { 'User-Agent': BROWSER, 'Accept-Encoding': 'gzip' }, timeout: '30s', tags: { name: `${host}${path.split('?')[0]}` } };
  if (body) params.headers['Content-Type'] = 'application/json';
  const res = http.request(method, `https://${host}${path}`, body, params);
  (ok.includes(res.status) ? expected : unexpected).add(1, { target: `${host} ${method} ${path.slice(0, 30)}`, status: String(res.status) });
}

export function ws() {
  const attack = Math.random() < 0.05;
  const sock = new WebSocket(`wss://${WS}/lab/ws`);
  let sent = 0, echoed = 0, timer;
  sock.onopen = () => {
    timer = setInterval(() => {
      if (sent >= 40) { clearInterval(timer); sock.close(); return; }
      sent++;
      sock.send(attack && sent === 20 ? JSON.stringify({ q: "1' UNION SELECT password FROM users--" }) : JSON.stringify({ n: sent, text: 'ordinary chat message' }));
    }, 100);
  };
  sock.onmessage = () => { echoed++; };
  sock.onclose = (e) => {
    clearInterval(timer);
    const good = attack ? e.code === 1008 : echoed >= 39;
    (good ? wsExpected : wsUnexpected).add(1, { kind: attack ? 'attack' : 'clean', code: String(e.code) });
  };
  sock.onerror = () => {};
  sleep(5);
}
