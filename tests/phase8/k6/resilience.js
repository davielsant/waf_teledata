// Phase 8 load and failure test (lab). Run from the load generator while tests/phase8/failover.sh
// stops and restarts services on the WAF host on a fixed timeline:
//   START=$(( $(date +%s) + 45 ))   # the same value for both machines: a shared clock origin
//   docker run --rm -v "$PWD/tests/phase8/k6:/s:ro" -e WAF_IP=<waf address> -e START=$START grafana/k6:2.4.0 run /s/resilience.js
//   (on the WAF host, at the same time) START=$START bash ../tests/phase8/failover.sh --lab
//
// Timeline (seconds from the start; failover.sh follows the same one):
//   0-60     baseline
//   60-180   control plane down (postgres, ingestor, api, learning, intel-worker stopped)
//   180-240  control plane back
//   240-300  waf-agent restarted
//   300-330  waf-proxy restarted (single node: requests fail until it is back)
//   330-420  after
// Legitimate traffic (40 req/s, blog) must be served and attacks (2 req/s, shop) refused in every
// window except proxy_restart, whose failures are counted and timed instead.
import http from 'k6/http';
import { Counter, Trend } from 'k6/metrics';
import { sleep } from 'k6';

const WAF = __ENV.WAF_IP;
const BROWSER = 'Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0';
const WINDOWS = [
  ['baseline', 0, 60], ['cp_down', 60, 180], ['cp_back', 180, 240], ['agent_restart', 240, 300], ['proxy_restart', 300, 330], ['after', 330, 420],
];
const legit = {}, legitBad = {}, attack = {}, attackBad = {}, latency = {};
for (const [w] of WINDOWS) {
  legit[w] = new Counter(`legit_${w}`);
  legitBad[w] = new Counter(`legit_unexpected_${w}`);
  attack[w] = new Counter(`attack_${w}`);
  attackBad[w] = new Counter(`attack_unexpected_${w}`);
  latency[w] = new Trend(`legit_ms_${w}`, true);
}
const firstFail = new Trend('proxy_restart_first_failure_s');
const lastFail = new Trend('proxy_restart_last_failure_s');

const thresholds = {};
for (const [w] of WINDOWS) {
  thresholds[`legit_${w}`] = ['count>0'];
  if (w !== 'proxy_restart') {
    thresholds[`legit_unexpected_${w}`] = ['count==0'];
    thresholds[`attack_unexpected_${w}`] = ['count==0'];
  }
}

export const options = {
  insecureSkipTLSVerify: true,
  hosts: { 'shop.lab.test': WAF, 'blog.lab.test': WAF },
  scenarios: {
    legit: { executor: 'constant-arrival-rate', rate: 40, timeUnit: '1s', duration: '420s', preAllocatedVUs: 60, maxVUs: 200, exec: 'legitimate' },
    attacks: { executor: 'constant-arrival-rate', rate: 2, timeUnit: '1s', duration: '420s', preAllocatedVUs: 5, maxVUs: 20, exec: 'attacks' },
  },
  thresholds,
  setupTimeout: '120s',
  summaryTrendStats: ['p(50)', 'p(95)', 'p(99)', 'max', 'count'],
};

// Both machines count from START (epoch seconds, NTP-synchronised hosts), so the windows below are
// the same instants as failover.sh's actions. Setup waits for it.
export function setup() {
  const start = Number(__ENV.START) * 1000;
  if (!start) throw new Error('START (epoch seconds) is required');
  while (Date.now() < start) sleep(0.05);
  return { start };
}

function windowOf(start) {
  const t = (Date.now() - start) / 1000;
  for (const [w, a, b] of WINDOWS) if (t >= a && t < b) return [w, t];
  return ['after', t];
}

const headers = { 'User-Agent': BROWSER, Accept: '*/*', 'Accept-Language': 'es' };

export function legitimate(data) {
  const [w, t] = windowOf(data.start);
  const i = Math.floor(Math.random() * 3);
  let r;
  if (i === 0) r = http.get(`https://blog.lab.test/articles/${Math.floor(t)}?w=${w}`, { headers, timeout: '10s' });
  else if (i === 1) r = http.get(`https://blog.lab.test/search?q=waf+tuning&w=${w}`, { headers, timeout: '10s' });
  else r = http.post(`https://blog.lab.test/api/comments?w=${w}`, JSON.stringify({ name: 'Ana', text: 'Great article, thanks!' }),
    { headers: Object.assign({ 'Content-Type': 'application/json' }, headers), timeout: '10s' });
  legit[w].add(1);
  if (r.status !== 200) {
    legitBad[w].add(1);
    if (w === 'proxy_restart' || w === 'after' || w === 'agent_restart') {
      firstFail.add(t);
      lastFail.add(t);
    }
  } else {
    latency[w].add(r.timings.duration);
  }
}

export function attacks(data) {
  const [w] = windowOf(data.start);
  // A marker per window lets the evidence count the stored events of each window afterwards.
  const r = http.get(`https://shop.lab.test/p8attack?w=${w}&id=1%27%20OR%20%271%27%3D%271`, { headers, timeout: '10s' });
  attack[w].add(1);
  if (r.status !== 403 && w !== 'proxy_restart') attackBad[w].add(1);
}

export function handleSummary(data) {
  const out = {};
  for (const [name, m] of Object.entries(data.metrics)) {
    if (/^(legit|attack|proxy_restart)/.test(name)) out[name] = m.values;
  }
  return { stdout: JSON.stringify(out, null, 1) + '\n', '/out/summary.json': JSON.stringify(data, null, 1) };
}
