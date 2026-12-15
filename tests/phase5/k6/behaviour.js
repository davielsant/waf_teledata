// Phase 5 k6 scenarios with expected triggers (lab). Run from the load generator against the WAF's
// public address with the lab policy of deploy/lab/sites.json:
//   docker run --rm -v "$PWD/tests/phase5/k6:/s:ro" -e WAF_IP=<waf address> grafana/k6:2.4.0 run /s/behaviour.js
// Every scenario has its own address-independent expectation expressed as a threshold, so the run
// fails (exit code 99) when a trigger does not fire or fires where it must not.
import http from 'k6/http';
import { Counter } from 'k6/metrics';

const WAF = __ENV.WAF_IP;
const params = (host, extra = {}) => ({ headers: Object.assign({ Host: host, Accept: 'text/html', 'Accept-Language': 'es' }, extra), redirects: 0 });
const BROWSER = 'Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0';

const steadyServed = new Counter('steady_served');
const steadyRefused = new Counter('steady_refused');
const burstServed = new Counter('burst_served');
const burstRefused = new Counter('burst_refused');
const login401 = new Counter('login_failed_401');
const login429 = new Counter('login_locked_429');
const scanner403 = new Counter('scanner_refused_403');
const fakeBot403 = new Counter('fake_crawler_refused_403');
const browser200 = new Counter('browser_served_200');
const detect200 = new Counter('detect_site_served');

export const options = {
  insecureSkipTLSVerify: true,
  hosts: { 'shop.lab.test': WAF, 'juice.lab.test': WAF, 'blog.lab.test': WAF },
  scenarios: {
    // 1 request/s on a 20 per 10 s limit (2/s): legitimate pace, nothing may be refused.
    steady: { executor: 'constant-arrival-rate', rate: 1, timeUnit: '1s', duration: '20s', preAllocatedVUs: 2, exec: 'steady' },
    // 60 requests as fast as possible: the first ~20 served, the rest refused (429), then blocked 30 s.
    burst: { executor: 'per-vu-iterations', vus: 1, iterations: 60, startTime: '25s', exec: 'burst', maxDuration: '30s' },
    // Wrong passwords on the Juice Shop login: 5 failures pass to the application (401), then 429.
    login: { executor: 'per-vu-iterations', vus: 1, iterations: 9, startTime: '60s', exec: 'login', maxDuration: '30s' },
    // Scanner User-Agent and a fake Googlebot (not from Google's ranges) refused; a browser served.
    bots: { executor: 'per-vu-iterations', vus: 1, iterations: 5, startTime: '95s', exec: 'bots', maxDuration: '30s' },
    // The detection-mode site logs a burst but never refuses it.
    detect: { executor: 'per-vu-iterations', vus: 1, iterations: 40, startTime: '100s', exec: 'detect', maxDuration: '30s' },
  },
  thresholds: {
    steady_refused: ['count==0'],
    steady_served: ['count>=18'],
    burst_served: ['count>=20', 'count<=26'],
    burst_refused: ['count>=34'],
    login_failed_401: ['count==5'],
    login_locked_429: ['count==4'],
    scanner_refused_403: ['count==5'],
    fake_crawler_refused_403: ['count==5'],
    browser_served_200: ['count==5'],
    detect_site_served: ['count==40'],
  },
};

const tally = (r, served, refused, okStatus, refusedStatus) => {
  if (r.status === okStatus) served.add(1);
  else if (r.status === refusedStatus) refused.add(1);
};

export function steady() {
  tally(http.get(`https://shop.lab.test/api/items?p=steady`, params('shop.lab.test', { 'User-Agent': BROWSER })), steadyServed, steadyRefused, 200, 429);
}

export function burst() {
  tally(http.get(`https://shop.lab.test/api/items?p=burst`, params('shop.lab.test', { 'User-Agent': BROWSER })), burstServed, burstRefused, 200, 429);
}

export function login() {
  const body = JSON.stringify({ email: 'k6-bruteforce@juice-sh.op', password: 'wrong-password-k6' });
  const r = http.post(`https://juice.lab.test/rest/user/login`, body,
    params('juice.lab.test', { 'User-Agent': BROWSER, 'Content-Type': 'application/json', Accept: 'application/json' }));
  if (r.status === 401) login401.add(1);
  if (r.status === 429) login429.add(1);
}

export function bots() {
  if (http.get(`https://shop.lab.test/products`, params('shop.lab.test', { 'User-Agent': 'sqlmap/1.8.11#stable (https://sqlmap.org)' })).status === 403) scanner403.add(1);
  const fake = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';
  if (http.get(`https://shop.lab.test/products`, params('shop.lab.test', { 'User-Agent': fake })).status === 403) fakeBot403.add(1);
  if (http.get(`https://shop.lab.test/products`, params('shop.lab.test', { 'User-Agent': BROWSER })).status === 200) browser200.add(1);
}

export function detect() {
  if (http.get(`https://blog.lab.test/api/posts`, params('blog.lab.test', { 'User-Agent': BROWSER })).status === 200) detect200.add(1);
}
